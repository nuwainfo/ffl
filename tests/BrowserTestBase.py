#!/usr/bin/env python
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
#
# FastFileLink CLI - Fast, no-fuss file sharing
# Copyright (C) 2025-2026 FastFileLink contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import os
import re
import json
import platform
import shutil
import subprocess
import tempfile
import threading
import time
import psutil

from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

CONCURRENT_WEBRTC_DOWNLOADS = int(os.getenv('TEST_CONCURRENT_E2EE_DOWNLOADS', '1'))

import undetected_chromedriver as uc

from get_gecko_driver import GetGeckoDriver
from selenium import webdriver
from selenium.common.exceptions import TimeoutException, WebDriverException
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options as ChromeOptions
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.firefox.options import Options as FirefoxOptions
from selenium.webdriver.firefox.service import Service as FirefoxService
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from .CoreTestBase import FastFileLinkTestBase


# ---------------------------
# Browser Test Base Class
# ---------------------------
class BrowserTestBase(FastFileLinkTestBase):
    """Base class for browser-based download tests (Chrome, Firefox)"""

    USE_BLOB_THRESHOLD = 10 * 1024 * 1024 # 10MB, see static/index.html USE_BLOB_THRESHOLD
    # Pinned so server-localized text (e.g. OTP email subject "[FastFileLink] ...") does not depend on the host OS locale.
    BROWSER_LANGUAGE = "en-US"
    FIREFOX_CONSOLE_LOG_MAX = int(os.getenv("FFL_FIREFOX_CONSOLE_LOG_MAX", "400"))
    FIREFOX_DRIVER_START_ATTEMPTS = max(1, int(os.getenv("FFL_FIREFOX_DRIVER_START_ATTEMPTS", "20")))
    FIREFOX_DRIVER_START_RETRY_DELAY_SECONDS = max(
        0.0, float(os.getenv("FFL_FIREFOX_DRIVER_START_RETRY_DELAY_SECONDS", "5"))
    )

    DEFAULT_FILE_SIZE = USE_BLOB_THRESHOLD + 2 * 1024 * 1024 # > USE_BLOB_THRESHOLD, so use StreamSaver
    _geckoDriverPath = None
    _geckoDriverLock = threading.Lock()

    @staticmethod
    def _isHeadlessEnabled():
        value = os.getenv("FFL_BROWSER_HEADLESS", "True").strip().lower()
        return value not in ("0", "false", "no", "off")

    def __init__(self, methodName='runTest', fileSizeBytes=None):
        super().__init__(methodName, fileSizeBytes=fileSizeBytes)

    def setUp(self):
        """Set up test environment including browser download directories"""
        super().setUp()

        # Create separate download directories for different browsers
        self.chromeDownloadDir = os.path.join(self.tempDir, "chrome_downloads")
        self.firefoxDownloadDir = os.path.join(self.tempDir, "firefox_downloads")

        os.makedirs(self.chromeDownloadDir, exist_ok=True)
        os.makedirs(self.firefoxDownloadDir, exist_ok=True)

        # Keep track of active drivers for cleanup
        self.activeDrivers = []
        self.activeChromeProfileDirs = []
        self.activeFirefoxProfileDirs = []
        self._consoleLogCursorBySession = {}

    @staticmethod
    def _safePrint(message):
        try:
            print(message)
        except UnicodeEncodeError:
            encoded = str(message).encode('cp950', errors='replace').decode('cp950', errors='replace')
            print(encoded)

    def _getBrowserDownloadDir(self, browserName, index=0):
        if browserName == 'chrome':
            baseDir = self.chromeDownloadDir
        elif browserName == 'firefox':
            baseDir = self.firefoxDownloadDir
        else:
            raise ValueError(f"Unsupported browser for download dir allocation: {browserName}")

        if CONCURRENT_WEBRTC_DOWNLOADS <= 1:
            return baseDir

        dirPath = os.path.join(baseDir, f"user_{index}")
        os.makedirs(dirPath, exist_ok=True)
        return dirPath

    def tearDown(self):
        """Clean up test environment including browser instances"""
        # Clean up any remaining browser instances with timeout
        for idx, driver in enumerate(self.activeDrivers):
            servicePid = self._getDriverServicePid(driver)
            cleanupComplete = threading.Event()

            def quitDriver():
                try:
                    driver.quit()
                except Exception as e:
                    print(f"[Test] Warning: Failed to cleanup driver {idx}: {e}")
                finally:
                    cleanupComplete.set()

            # Run driver.quit() in a separate thread with timeout
            cleanupThread = threading.Thread(target=quitDriver)
            cleanupThread.daemon = True
            cleanupThread.start()

            # Wait up to 5 seconds for cleanup
            if not cleanupComplete.wait(timeout=5):
                print(f"[Test] Warning: Driver {idx} cleanup timed out after 5 seconds - forcing continue")
                self._killDriverServiceProcessTree(servicePid)
            else:
                self._killDriverServiceProcessTree(servicePid)

        for profileDir in self.activeChromeProfileDirs + self.activeFirefoxProfileDirs:
            try:
                shutil.rmtree(profileDir, ignore_errors=True)
            except Exception as e:
                print(f"[Test] Warning: Failed to clean browser profile dir {profileDir}: {e}")

        super().tearDown()

    def _getDriverServicePid(self, driver):
        try:
            service = getattr(driver, 'service', None)
            process = getattr(service, 'process', None)
            pid = getattr(process, 'pid', None)
            if pid:
                return int(pid)
        except Exception as e:
            print(f"[Test] Warning: Failed to inspect driver service pid: {e}")

        return None

    def _killDriverServiceProcessTree(self, servicePid):
        if not servicePid:
            return

        try:
            root = psutil.Process(servicePid)
            processTree = root.children(recursive=True)
        except psutil.NoSuchProcess:
            # Process already exited on its own (e.g. chromedriver shutting down
            # between our liveness check and enumerating its children) -- nothing
            # left to kill.
            return
        except Exception as e:
            print(f"[Test] Warning: Failed to inspect driver service {servicePid}: {e}")
            return

        processTree.append(root)

        for proc in reversed(processTree):
            try:
                proc.kill()
            except psutil.NoSuchProcess:
                continue
            except psutil.AccessDenied as e:
                print(f"[Test] Warning: Access denied killing browser process {proc.pid}: {e}")
            except Exception as e:
                print(f"[Test] Warning: Failed to kill browser process {proc.pid}: {e}")

    def _setupChromeDriver(self, downloadDir):
        """Setup undetected Chrome WebDriver"""
        prefs = {
            "download.default_directory": downloadDir,
            "download.prompt_for_download": False,
            "download.directory_upgrade": True,
            "safebrowsing.enabled": True,
            "safebrowsing.disable_download_protection": True,
            "profile.default_content_setting_values.automatic_downloads": 1,
            "intl.accept_languages": self.BROWSER_LANGUAGE,
        }

        useStandardChromeDriver = self._shouldUseStandardChromeDriver()
        options = ChromeOptions() if useStandardChromeDriver else uc.ChromeOptions()
        chromeBinary = self._getChromeBinaryPath()
        if not chromeBinary:
            self._raiseMissingBrowser("chrome")

        chromeBinary = self._resolveBrowserBinaryPath("chrome", chromeBinary)
        options.binary_location = chromeBinary
        print(f"[Test] Using Chrome binary: {chromeBinary}")

        chromeProfileDir = tempfile.mkdtemp(prefix="ffl_chrome_profile_")
        self.activeChromeProfileDirs.append(chromeProfileDir)
        options.add_argument(f'--user-data-dir={chromeProfileDir}')
        options.add_argument(f'--disk-cache-dir={os.path.join(chromeProfileDir, "cache")}')
        
        if self._isHeadlessEnabled():
            options.add_argument('--headless')
            
        options.add_argument(f'--lang={self.BROWSER_LANGUAGE}')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--disable-gpu')
        options.add_argument('--window-size=1920,1080')
        options.add_argument("--disable-cache") # Optional, not always effective
        options.add_experimental_option("prefs", prefs)
        options.set_capability('goog:loggingPrefs', {'browser': 'ALL', 'performance': 'ALL'})

        # Allow local HTTP static assets (mixed content) when STATIC_SERVER uses http://
        staticServer = os.environ.get("STATIC_SERVER", "")
        if staticServer.startswith("http://"):
            options.add_argument('--allow-running-insecure-content')
            options.add_argument('--allow-insecure-localhost')
            # Allow loading loopback static assets (e.g. http://localhost:8000) from HTTPS share pages
            # in test runs where STATIC_SERVER points to localhost.
            options.add_argument('--disable-features=BlockInsecurePrivateNetworkRequests,PrivateNetworkAccessSendPreflights')
            options.add_argument(f'--unsafely-treat-insecure-origin-as-secure={staticServer}')
            options.add_argument('--disable-web-security')
        
        versionMain = self._getChromeDriverVersionMain()
        if useStandardChromeDriver:
            driver = webdriver.Chrome(options=options, service=self._createChromeService())
        elif versionMain is not None:
            print(f"[Test] Using ChromeDriver major version {versionMain}")
            driver = uc.Chrome(options=options, version_main=versionMain)
        else:
            driver = uc.Chrome(options=options)

        try:
            serviceUrl = getattr(getattr(driver, "service", None), "service_url", None)
            if serviceUrl:
                print(f"[Test] ChromeDriver service URL: {serviceUrl}")
        except Exception as e:
            print(f"[Test] Warning: failed to read ChromeDriver service URL: {e}")

        try:
            print(f"[Test] ChromeDriver session ID: {driver.session_id}")
        except Exception as e:
            print(f"[Test] Warning: failed to read ChromeDriver session ID: {e}")

        try:
            debuggerAddress = driver.capabilities.get("goog:chromeOptions", {}).get("debuggerAddress")
            if debuggerAddress:
                print(f"[Test] Chrome debugger address: {debuggerAddress}")
        except Exception as e:
            print(f"[Test] Warning: failed to read Chrome debugger address: {e}")
            
        self._configureChromeDownloadBehavior(driver, downloadDir)

        self.activeDrivers.append(driver)
        return driver

    def _shouldUseStandardChromeDriver(self):
        configuredValue = os.getenv("FFL_USE_STANDARD_CHROMEDRIVER", "").strip().lower()
        if configuredValue:
            return configuredValue in ("1", "true", "yes", "on")

        return platform.system() != "Windows"

    def _getChromeBinaryCandidates(self):
        candidates = []
        configuredBinary = os.getenv('CHROME_BIN', '').strip()
        if configuredBinary:
            candidates.append(configuredBinary)

        if platform.system() == "Windows":
            candidates.extend([
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ])
        else:
            candidates.extend([
                shutil.which('google-chrome-stable'),
                shutil.which('google-chrome'),
                shutil.which('chrome'),
                shutil.which('chromium-browser'),
                shutil.which('chromium'),
            ])

        return [candidate for candidate in candidates if candidate]

    def _getChromeBinaryPath(self):
        for chromeBinary in self._getChromeBinaryCandidates():
            if os.path.isfile(chromeBinary):
                return chromeBinary
        return None

    def _getFirefoxBinaryCandidates(self):
        candidates = []
        configuredBinary = os.getenv('FIREFOX_BIN', '').strip()
        if configuredBinary:
            candidates.append(configuredBinary)

        if platform.system() == "Windows":
            candidates.extend([
                r"C:\Program Files\Mozilla Firefox\firefox.exe",
                r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
            ])
        elif platform.system() == "Darwin":
            candidates.append("/Applications/Firefox.app/Contents/MacOS/firefox")
        else:
            candidates.extend([
                shutil.which('firefox'),
                shutil.which('firefox-esr'),
            ])

        return [candidate for candidate in candidates if candidate]

    def _getFirefoxBinaryPath(self):
        for firefoxBinary in self._getFirefoxBinaryCandidates():
            if os.path.isfile(firefoxBinary):
                return firefoxBinary
        return None

    def _getLinuxBrowserInstallCommand(self):
        return (
            "cat > /etc/yum.repos.d/google-chrome.repo <<'EOF'\n"
            "[google-chrome]\n"
            "name=google-chrome\n"
            "baseurl=http://dl.google.com/linux/rpm/stable/x86_64\n"
            "enabled=1\n"
            "gpgcheck=1\n"
            "gpgkey=https://dl-ssl.google.com/linux/linux_signing_key.pub\n"
            "EOF\n"
            "yum install -y google-chrome-stable firefox"
        )

    def _raiseMissingBrowser(self, browserName):
        if browserName == "chrome":
            candidates = self._getChromeBinaryCandidates()
            label = "Chrome"
        elif browserName == "firefox":
            candidates = self._getFirefoxBinaryCandidates()
            label = "Firefox"
        else:
            candidates = []
            label = browserName

        messageLines = [
            f"[Test] ERROR: {label} browser binary not found.",
        ]
        if candidates:
            messageLines.append(f"[Test] Checked candidates: {candidates}")

        if platform.system() == "Linux":
            messageLines.append("[Test] Run the following commands as root, then re-run the test:")
            messageLines.append(self._getLinuxBrowserInstallCommand())
            messageLines.append("[Test] Chromium might work in some environments, but these tests are validated with google-chrome-stable.")

        raise RuntimeError("\n".join(messageLines))

    def _getChromeDriverVersionMain(self):
        """Match ChromeDriver major version to the locally installed browser when possible."""
        configuredVersion = os.getenv('CHROME_DRIVER_VERSION', '').strip()
        if configuredVersion:
            return int(configuredVersion)

        for chromeBinary in self._getChromeBinaryCandidates():
            try:
                if platform.system() == "Windows" and os.path.isfile(chromeBinary):
                    result = subprocess.run(
                        [
                            "powershell",
                            "-NoProfile",
                            "-Command",
                            f"(Get-Item '{chromeBinary}').VersionInfo.ProductVersion",
                        ],
                        capture_output=True,
                        check=True,
                        text=True,
                    )
                else:
                    result = subprocess.run(
                        [chromeBinary, '--version'],
                        capture_output=True,
                        check=True,
                        text=True,
                    )
            except Exception as e:
                print(f"[Test] Warning: Failed to inspect Chrome binary {chromeBinary}: {e}")
                continue

            versionOutput = (result.stdout or result.stderr or '').strip()
            match = re.search(r'(\d+)\.\d+\.\d+\.\d+', versionOutput)
            if match:
                return int(match.group(1))

        return None

    def _configureChromeDownloadBehavior(self, driver, downloadDir):
        """Configure Chrome downloads using both new and legacy CDP APIs."""
        behaviorSet = False

        for command in ("Browser.setDownloadBehavior", "Page.setDownloadBehavior"):
            try:
                self._executeChromeCdpCmdWithTimeout(
                    driver,
                    command,
                    {
                        "behavior": "allow",
                        "downloadPath": downloadDir,
                        "eventsEnabled": True
                    },
                )
                print(f"[Test] Configured Chrome download behavior via {command}")
                behaviorSet = True
            except Exception as e:
                print(f"[Test] Warning: Failed to set download behavior via {command}: {e}")

        try:
            self._executeChromeCdpCmdWithTimeout(driver, "Network.enable", {})
            self._executeChromeCdpCmdWithTimeout(driver, "Network.setCacheDisabled", {"cacheDisabled": True})
        except Exception as e:
            print(f"[Test] Warning: Failed to configure Chrome network CDP: {e}")

        if not behaviorSet:
            print("[Test] Warning: Chrome download behavior was not configured via CDP")

    def _executeChromeCdpCmdWithTimeout(self, driver, command, params, timeout=15):
        """Run a Chrome CDP command with a hard timeout so flaky local RPC does not hang tests."""
        result = {}
        error = {}
        completed = threading.Event()

        def run():
            try:
                result["value"] = driver.execute_cdp_cmd(command, params)
            except Exception as e:
                error["value"] = e
            finally:
                completed.set()

        worker = threading.Thread(target=run, daemon=True)
        worker.start()

        if not completed.wait(timeout):
            raise TimeoutError(f"{command} timed out after {timeout}s")

        if "value" in error:
            raise error["value"]

        return result.get("value")

    def _isChromeDriver(self, driver):
        """Return True when the supplied Selenium driver is Chrome-based."""
        if not driver:
            return False

        try:
            return 'chrome' in driver.capabilities.get('browserName', '').lower()
        except Exception:
            return False

    def _setupFirefoxDriver(self, downloadDir):
        """Setup Firefox WebDriver with get-gecko-driver"""
        firefoxBinary = self._getFirefoxBinaryPath()
        if not firefoxBinary:
            self._raiseMissingBrowser("firefox")

        with self._geckoDriverLock:
            if not self._geckoDriverPath:
                getDriver = GetGeckoDriver()
                geckoDriverDir = None
                try:
                    print("[Test] Installing GeckoDriver...")
                    geckoDriverDir = getDriver.install()
                    print(f"[Test] GeckoDriver installed to: {geckoDriverDir}")
                except Exception as e:
                    # Print the error but continue - driver might already be installed
                    print(f"[Test] Warning during GeckoDriver installation: {e}")
                    print(f"[Test] Exception type: {type(e).__name__}")
                    import traceback
                    print(f"[Test] Traceback: {traceback.format_exc()}")

                    # Try to extract path from error message (for "Text file busy" errors)
                    # Example: OSError: [Errno 26] Text file busy: 'geckodriver/0.36.0/bin/geckodriver'
                    errorStr = str(e)
                    if 'geckodriver' in errorStr.lower():
                        import re
                        # Try to extract path from error message
                        pathMatch = re.search(r"['\"]([^'\"]*geckodriver[^'\"]*)['\" ]", errorStr)
                        if pathMatch:
                            extractedPath = pathMatch.group(1)
                            print(f"[Test] Extracted path from error: {extractedPath}")
                            if os.path.isfile(extractedPath):
                                # Use the directory containing the geckodriver executable
                                geckoDriverDir = os.path.dirname(extractedPath)
                                print(f"[Test] Using directory from extracted path: {geckoDriverDir}")
                            elif os.path.isfile(os.path.abspath(extractedPath)):
                                # Try absolute path
                                absPath = os.path.abspath(extractedPath)
                                geckoDriverDir = os.path.dirname(absPath)
                                print(f"[Test] Using directory from absolute path: {geckoDriverDir}")

                    # Fallback: Try to get output path from driver object
                    if not geckoDriverDir and hasattr(getDriver, 'output_path'):
                        geckoDriverDir = getDriver.output_path
                        print(f"[Test] Attempting to use output_path: {geckoDriverDir}")

                # Check if we got a valid directory
                if not geckoDriverDir:
                    raise Exception(
                        f"GeckoDriver installation failed and no valid output path found. "
                        f"Install GeckoDriver manually or check the error above."
                    )

                if platform.system() == "Windows":
                    geckoDriverPath = os.path.join(geckoDriverDir, "geckodriver.exe")
                else:
                    geckoDriverPath = os.path.join(geckoDriverDir, "geckodriver")

                if not os.path.isfile(geckoDriverPath):
                    raise Exception(f"GeckoDriver executable not found at: {geckoDriverPath}")

                self._geckoDriverPath = geckoDriverPath
                print(f"[Test] Using GeckoDriver: {geckoDriverPath}")

        geckoDriverPath = self._geckoDriverPath

        firefoxOptions = FirefoxOptions()
        firefoxOptions.add_argument('-no-remote')
        if self._isHeadlessEnabled():
            firefoxOptions.add_argument('--headless')

        firefoxBinary = self._resolveBrowserBinaryPath("firefox", firefoxBinary)
        firefoxOptions.binary_location = firefoxBinary
        print(f"[Test] Using Firefox binary: {firefoxBinary}")

        firefoxOptions.set_preference("intl.accept_languages", self.BROWSER_LANGUAGE)
        firefoxOptions.set_preference("browser.download.folderList", 2)
        firefoxOptions.set_preference("browser.download.manager.showWhenStarting", False)
        firefoxOptions.set_preference("browser.download.dir", downloadDir)
        firefoxOptions.set_preference(
            "browser.helperApps.neverAsk.saveToDisk", "application/octet-stream,application/binary,application/x-binary"
        )

        # Allow local HTTP static assets (mixed content) when STATIC_SERVER uses http://
        staticServer = os.environ.get("STATIC_SERVER", "")
        if staticServer.startswith("http://"):
            firefoxOptions.set_preference("security.mixed_content.block_active_content", False)
            firefoxOptions.set_preference("security.mixed_content.block_display_content", False)
            firefoxOptions.set_preference("security.insecure_connection_text.enabled", False)

        driver = self._startFirefoxDriverWithRetry(geckoDriverPath, firefoxOptions)
        self.activeDrivers.append(driver)
        return driver

    def _resolveBrowserBinaryPath(self, browserName, binaryPath):
        return binaryPath

    def _createChromeService(self):
        return ChromeService()

    def _createFirefoxService(self, geckoDriverPath):
        return FirefoxService(executable_path=geckoDriverPath)

    def _startFirefoxDriverWithRetry(self, geckoDriverPath, firefoxOptions):
        lastError = None
        for attemptIndex in range(1, self.FIREFOX_DRIVER_START_ATTEMPTS + 1):
            service = self._createFirefoxService(geckoDriverPath)
            try:
                return webdriver.Firefox(service=service, options=firefoxOptions)
            except WebDriverException as exc:
                lastError = exc
                message = str(exc)
                isConnectableServiceError = "Can not connect to the Service" in message
                isLastAttempt = attemptIndex >= self.FIREFOX_DRIVER_START_ATTEMPTS
                if not isConnectableServiceError or isLastAttempt:
                    raise

                print(
                    f"[Test] Warning: Firefox WebDriver service did not become connectable "
                    f"(attempt {attemptIndex}/{self.FIREFOX_DRIVER_START_ATTEMPTS}). Retrying..."
                )
                time.sleep(self.FIREFOX_DRIVER_START_RETRY_DELAY_SECONDS)

        raise lastError

    def _attachConsoleMirror(self, driver):
        """Attach console log mirroring to capture browser console logs in window.__TEST_LOGS__

        This works for both Chrome and Firefox by intercepting console methods
        and storing logs in a JavaScript array that can be retrieved later.
        """
        driver.execute_script(
            """
            (function() {
                if (window.__TEST_LOGS__) return;
                window.__TEST_LOGS__ = [];
                window.__TEST_LOGS_MAX__ = arguments[0];
                const levels = ['log', 'info', 'warn', 'error', 'debug'];
                const orig = {};

                function serialize(v) {
                    try {
                        if (v === null) return 'null';
                        if (v === undefined) return 'undefined';
                        if (typeof v === 'object') return JSON.stringify(v);
                        return String(v);
                    } catch (e) {
                        return '[unserializable]';
                    }
                }

                levels.forEach(level => {
                    orig[level] = console[level];
                    console[level] = function(...args) {
                        try {
                            window.__TEST_LOGS__.push([Date.now(), level, args.map(serialize).join(' ')]);
                            if (window.__TEST_LOGS__.length > window.__TEST_LOGS_MAX__) {
                                window.__TEST_LOGS__.splice(0, window.__TEST_LOGS__.length - window.__TEST_LOGS_MAX__);
                            }
                        } catch (_) {}
                        try {
                            return orig[level].apply(console, args);
                        } catch (_) {}
                    };
                });
              })();
          """,
            self.FIREFOX_CONSOLE_LOG_MAX,
        )

    def _getConsoleLogs(self, driver, incremental=True):
        """Retrieve captured console logs from window.__TEST_LOGS__

        Returns:
            List of tuples: [(timestamp, level, message), ...]
        """
        try:
            sessionId = getattr(driver, "session_id", None) or "default"
            cursor = self._consoleLogCursorBySession.get(sessionId, 0) if incremental else 0
            payload = driver.execute_script(
                """
                const allLogs = window.__TEST_LOGS__ || [];
                const startIndex = Math.max(0, arguments[0] || 0);
                return {
                    nextCursor: allLogs.length,
                    logs: allLogs.slice(startIndex)
                };
                """,
                cursor,
            )
            logs = (payload or {}).get("logs") or []
            nextCursor = (payload or {}).get("nextCursor")
            if isinstance(nextCursor, int):
                self._consoleLogCursorBySession[sessionId] = nextCursor
            return logs if logs else []
        except Exception as e:
            print(f"[Test] Warning: Failed to retrieve console logs: {e}")
            return []

    def _enableTargetDiscovery(self, driver):
        """Enable Chrome DevTools Protocol target discovery for debugging

        This enables monitoring of browser targets (pages, iframes, workers) which is useful
        for debugging StreamSaver mitm iframe issues in headless Chrome.

        Args:
            driver: Chrome WebDriver instance
        """
        try:
            driver.execute_cdp_cmd("Target.setDiscoverTargets", {"discover": True})
            print("[CDP] Target discovery enabled")
        except Exception as e:
            print(f"[CDP] Failed to enable Target discovery: {e}")

    def _drainAndPrintTargetEvents(self, driver):
        """Extract and print CDP Target events from performance log

        Drains Target creation/destruction events from Chrome's performance log to help debug
        StreamSaver mitm iframe lifecycle issues. Returns a snapshot of active targets.

        Args:
            driver: Chrome WebDriver instance

        Returns:
            dict: Mapping of targetId to URL for active targets
        """
        import json
        targets = {}
        if not hasattr(self, '_printedEvents'):
            self._printedEvents = set()
        try:
            logs = driver.get_log("performance")
            for entry in logs:
                try:
                    msg = json.loads(entry["message"])["message"]
                    msgStr = str(msg)
                    if msgStr not in self._printedEvents:
                        print(msg)
                        self._printedEvents.add(msgStr)
                except Exception as e:
                    print(e)
                    continue

                method = msg.get("method", "")
                params = msg.get("params", {})
                if method in ("Target.targetCreated", "Target.targetInfoChanged", "Target.targetDestroyed"):
                    print("[CDP]", method, params)
                    info = params.get("targetInfo") or {}
                    url = info.get("url") or ""
                    targetId = (info.get("targetId") or params.get("targetId"))

                    if method != "Target.targetDestroyed":
                        if targetId:
                            targets[targetId] = url
                    else:
                        # Print last known URL when target is destroyed
                        knownUrl = targets.get(targetId, url)
                        print(f"[CDP] targetDestroyed targetId={targetId} url={knownUrl}")
        except Exception as e:
            print(f"[CDP] Failed to read performance log: {e}")
        return targets

    def _getBrowserLogs(self, driver, incremental=True):
        """Get browser console logs using appropriate method for the browser type

        For Chrome: Uses driver.get_log("browser") (native ChromeDriver support)
        For Firefox: Uses console mirror approach via _getConsoleLogs()

        Returns:
            List of log entries with unified format for both browsers
            Chrome format: [{'timestamp': ..., 'level': 'INFO'/'SEVERE'/etc, 'message': '...'}, ...]
            Firefox format: [(timestamp, level, message), ...]
        """
        # Detect browser type
        browserType = None
        try:
            caps = driver.capabilities
            browserName = caps.get('browserName', '').lower()
            if 'chrome' in browserName:
                browserType = 'chrome'
            elif 'firefox' in browserName:
                browserType = 'firefox'
        except Exception:
            pass

        if browserType == 'chrome':
            # Use native Chrome logging
            try:
                return driver.get_log("browser")
            except Exception as e:
                print(f"[Test] Warning: Failed to get Chrome logs via get_log: {e}")
                return []
        elif browserType == 'firefox':
            # Use console mirror for Firefox
            return self._getConsoleLogs(driver, incremental=incremental)
        else:
            print(f"[Test] Warning: Unknown browser type, cannot retrieve logs")
            return []

    def _triggerDownload(self, driver):
        """Try to trigger the download"""
        try:
            downloadButton = WebDriverWait(driver, 5).until(
                EC.element_to_be_clickable(
                    (By.XPATH, "//button[contains(text(), 'Download')] | //a[contains(text(), 'Download')]")
                )
            )
            downloadButton.click()
            print("[Test] Clicked download button")
            return
        except TimeoutException:
            pass

        try:
            downloadLink = WebDriverWait(driver, 5).until(EC.element_to_be_clickable((By.TAG_NAME, "a")))
            downloadLink.click()
            print("[Test] Clicked download link")
            return
        except TimeoutException:
            pass

        print("[Test] Assuming direct download link - waiting for download to start")

    def _waitForDownload(self, downloadDir, expectedFilename, timeout=60, driver=None):
        """Wait for the download to complete and return the path to the downloaded file"""

        def checkDownloadComplete():
            if not os.path.exists(downloadDir):
                return None

            try:
                for filename in os.listdir(downloadDir):
                    if filename == expectedFilename or filename.startswith(expectedFilename.split('.')[0]):
                        filePath = os.path.join(downloadDir, filename)
                        if not (
                            filename.endswith('.part') or filename.endswith('.crdownload') or filename.endswith('.tmp')
                        ):
                            if os.path.getsize(filePath) > 0:
                                return filePath
            except (OSError, PermissionError) as e:
                print(f"[Test] Error checking download directory: {e}")
                return None
            return None

        downloadedFile = None
        startTime = time.time()
        lastProgressSize = 0
        lastProgressTime = time.time()
        stallThreshold = 30 # Consider stalled if no progress for 30 seconds

        print(f"[Test] Waiting for download in: {downloadDir}")
        # Print expected filename with encoding handling for Windows console
        try:
            print(f"[Test] Expected filename: {expectedFilename}")
        except UnicodeEncodeError:
            print(f"[Test] Expected filename: <contains unicode characters>")

        while time.time() - startTime < timeout:
            downloadedFile = checkDownloadComplete()
            if downloadedFile:
                # Print with encoding handling for Windows console
                try:
                    print(f"[Test] Found downloaded file: {downloadedFile}")
                except UnicodeEncodeError:
                    print(f"[Test] Found downloaded file: <contains unicode characters>")
                break

            # Track download progress to detect stalls
            currentProgressSize = 0
            if os.path.exists(downloadDir):
                try:
                    currentFiles = os.listdir(downloadDir)
                    print(f"[Test] Current files in download dir: {self._getConsoleSafeText(currentFiles)}")
                    if currentFiles:
                        for filename in currentFiles:
                            filePath = os.path.join(downloadDir, filename)
                            try:
                                size = os.path.getsize(filePath)
                                print(f"[Test]   {self._getConsoleSafeText(filename)}: {size} bytes")
                                # Track .crdownload file size for stall detection
                                if filename.endswith('.crdownload') or filename.endswith('.part'):
                                    currentProgressSize = max(currentProgressSize, size)
                                    print(f"[Test]   -> Tracking progress file: {currentProgressSize} bytes")
                            except (OSError, PermissionError) as sizeErr:
                                print(f"[Test]   {filename}: size unavailable ({sizeErr})")
                except (OSError, PermissionError) as e:
                    print(f"[Test] Error listing download directory: {e}")

            # Debug: Always print current progress size
            # print(f"[Test] currentProgressSize={currentProgressSize}, lastProgressSize={lastProgressSize}, elapsed={time.time() - startTime:.1f}s")

            # Detect stalled download (no progress for stallThreshold seconds)
            if currentProgressSize > 0:
                if currentProgressSize > lastProgressSize:
                    # Progress detected
                    lastProgressSize = currentProgressSize
                    lastProgressTime = time.time()
                else:
                    # No progress
                    stallDuration = time.time() - lastProgressTime
                    if stallDuration > stallThreshold:
                        print(f"[Test] WARNING: Download appears stalled! No progress for {stallDuration:.1f} seconds")
                        print(f"[Test] Last progress: {lastProgressSize} bytes")
                        print(f"[Test] This may indicate a Chrome headless + StreamSaver issue")

            time.sleep(2)

        if driver:
            try:
                # Only Chrome supports performance logs via get_log
                logs = driver.get_log('performance')
                for entry in logs:
                    msg = json.loads(entry['message'])['message']
                    if msg.get('method') in ('Browser.downloadProgress', 'Network.loadingFailed'):
                        print('[CDP]', msg)
            except (AttributeError, Exception) as e:
                # Firefox and other browsers don't support get_log('performance')
                print(f"[Test] Performance logs not available for this browser: {e}")

        if not downloadedFile:
            if driver:
                # 如果超時或失敗時，再抓一次，常常能看到 targetDestroyed
                self._drainAndPrintTargetEvents(driver)

                browserLogs = self._getBrowserLogs(driver)
                # Print ALL browser logs on failure (no filtering)
                print("[Test] Browser logs at time of failure (all logs):")
                for logEntry in browserLogs:
                    message, level = self._normalizeLogEntry(logEntry)
                    self._safePrint(f"  [{level}] {message}")

        if not downloadedFile:
            try:
                filesInDir = os.listdir(downloadDir) if os.path.exists(downloadDir) else []
                raise Exception(
                    f"Download did not complete within {timeout} seconds. Files in download dir: {filesInDir}"
                )
            except (OSError, PermissionError) as e:
                raise Exception(
                    f"Download did not complete within {timeout} seconds. Error accessing download dir: {e}"
                )

        return downloadedFile

    def _normalizeLogEntry(self, logEntry):
        """Normalize log entry to unified format (message, level)

        Args:
            logEntry: Either dict (Chrome) or tuple (Firefox)

        Returns:
            tuple: (message, level)
        """
        if isinstance(logEntry, dict):
            return logEntry.get("message", ""), logEntry.get("level", "INFO")
        else:
            # Firefox format: (timestamp, level, message)
            timestamp, level, message = logEntry
            return message, level

    def _printBrowserLogs(self, logs=None, driver=None, logFilter=None, title=None):
        """Print browser console logs with optional filtering

        Args:
            logs: Pre-fetched list of browser logs (takes precedence if provided)
            driver: Browser WebDriver instance to fetch logs from (used if logs is None)
            logFilter: Optional callable(message, level) -> bool to filter logs.
                      If None, prints all logs. Return True to include the log entry.
            title: Optional custom title for the log section
        """
        if logs is not None:
            browserLogs = logs
        elif driver is not None:
            browserLogs = self._getBrowserLogs(driver, incremental=False)
        else:
            raise ValueError("Either logs or driver must be provided")

        if title:
            print(f"[Test] {title}:")
        elif logFilter is None:
            print("[Test] Browser logs (all logs):")
        else:
            print("[Test] Browser logs (filtered):")

        with open('browser_logs.log', 'w', encoding='utf-8') as f:
            for logEntry in browserLogs:
                message, level = self._normalizeLogEntry(logEntry)

                if logFilter is None or logFilter(message, level):
                    self._safePrint(f"  [{level}] {message}")
                    print(f"  [{level}] {message}", file=f)

    def _withBrowserFallbackDisabled(self, url):
        """Return URL with ?fallback=0 to disable browser-side HTTP fallback"""
        parsed = urlparse(url)
        queryItems = [
            (key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True) if key != 'fallback'
        ]
        queryItems.append(('fallback', '0'))
        newQuery = urlencode(queryItems)
        return urlunparse(parsed._replace(query=newQuery))

    def _injectWebRTCDataChannelDelayPatch(self, driver):
        """Inject JavaScript to delay WebRTC datachannel handler to avoid StreamSaver race condition

        This patches RTCPeerConnection to delay the datachannel event handler by 700ms after
        the channel opens. This prevents a race condition in Chrome headless where:
        1. StreamSaver starts navigating the mitm iframe
        2. WebRTC datachannel opens and starts receiving data immediately
        3. Chrome cancels the download because the iframe navigation isn't ready yet

        The 700ms delay allows the mitm iframe navigation to complete before data transfer starts.

        NOTE: Currently disabled by default (not injected) as the other two patches may be sufficient.
        Can be re-enabled by uncommenting the injection call in _downloadWithBrowser.

        Args:
            driver: Chrome WebDriver instance
        """
        script = """
(() => {
  const enablePatch = true;
  if (!enablePatch) return;

  const OriginalRTCPeerConnection = RTCPeerConnection;
  window.RTCPeerConnection = function(...args) {
    const pc = new OriginalRTCPeerConnection(...args);

    let userDefinedHandler = null;
    pc.addEventListener('datachannel', async (event) => {
      // Wait until channel is actually open before starting timer
      await new Promise((resolve) => {
        if (event.channel.readyState === 'open') return resolve();
        const onOpen = () => {
          event.channel.removeEventListener('open', onOpen);
          resolve();
        };
        event.channel.addEventListener('open', onOpen, { once: true });
      });

      // Delay 700ms to avoid StreamSaver mitm iframe navigation race condition
      await new Promise(resolve => setTimeout(resolve, 700));

      if (userDefinedHandler) {
        userDefinedHandler(event);
      }
    }, { once: false });

    // Intercept ondatachannel setter to store user's handler
    Object.defineProperty(pc, 'ondatachannel', {
      configurable: true,
      get() { return userDefinedHandler; },
      set(fn) { userDefinedHandler = fn; }
    });

    return pc;
  };
})();
"""
        # Currently disabled - can be enabled by uncommenting in _downloadWithBrowser
        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {"source": script})
        print(f"[Test] Delay WebRTC datachannel handler to avoid StreamSaver race condition for Jenkins Injected.")

    def _injectPerformanceTimelineMonitor(self, driver):
        """Inject JavaScript to monitor page load and iframe events via performance timeline

        This script logs timing information for debugging:
        - DOMContentLoaded event
        - Window load event
        - Iframe additions to DOM
        - Iframe load events

        Useful for debugging the StreamSaver mitm iframe lifecycle and identifying timing issues.

        Args:
            driver: Chrome WebDriver instance
        """
        script = """
(() => {
  const startTime = performance.now();
  const logTimestamp = (label) =>
    console.log('[CI-TIMELINE]', label, (performance.now() - startTime).toFixed(1), 'ms');

  document.addEventListener('DOMContentLoaded', () => logTimestamp('domcontentloaded'));
  window.addEventListener('load', () => logTimestamp('window-load'));

  const setupMutationObserver = () => {
    try {
      const rootElement = document.documentElement || document.body;
      if (!rootElement) return;

      const observer = new MutationObserver((mutations) => {
        for (const mutation of mutations) {
          for (const node of mutation.addedNodes) {
            if (node && node.nodeType === 1 && node.tagName === 'IFRAME') {
              logTimestamp('iframe added: ' + (node.src || '(no src yet)'));
              node.addEventListener('load', () => logTimestamp('iframe load: ' + (node.src || '')), { once: true });
            }
          }
        }
      });
      observer.observe(rootElement, { childList: true, subtree: true });
    } catch (e) {
      console.error('Failed to setup mutation observer:', e);
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', setupMutationObserver, { once: true });
  } else {
    setupMutationObserver();
  }
})();
"""
        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {"source": script})
        print(f"[Test] Monitor page load and iframe events via performance timeline for Jenkins Injected.")

    def _injectStreamSaverMitmPrewarm(self, driver):
        """Inject JavaScript to pre-warm StreamSaver mitm iframe and service worker

        This script fixes Chrome headless + StreamSaver race condition by:
        1. Prefetching the mitm.html file early (before StreamSaver needs it)
        2. Creating a hidden mitm iframe and waiting for it to load
        3. Pre-registering the service worker
        4. Exposing window.__MITM_READY__ promise that resolves when ready

        This ensures the mitm iframe and service worker are ready BEFORE WebRTC starts
        transferring data, preventing Chrome from canceling the download.

        Args:
            driver: Chrome WebDriver instance
        """
        script = r"""
(function() {
  // Page.addScriptToEvaluateOnNewDocument also runs in child frames.  Do not
  // bootstrap StreamSaver from its own mitm iframe, or each mitm document
  // creates another mitm iframe indefinitely.
  if (window.top !== window.self) return;

  if (window.__FFL_MITM_BOOTSTRAP__) return;
  window.__FFL_MITM_BOOTSTRAP__ = true;

  const MITM_URL = '/static/assets/mitm.html';

  // Preemptively tell StreamSaver which mitm to use (even if the main script sets it again later, it won't have side effects)
  try { window.streamSaver = window.streamSaver || {}; streamSaver.mitm = MITM_URL; } catch {}

  // Singleton: consider ready when mitm iframe loads or SW sends "streamsaver/ready"
  let resolveReady;
  const readyP = new Promise(r => { resolveReady = r; });
  window.__FFL_STREAMSAVER_READY__ = readyP;

  const markReady = () => { try { resolveReady(); } catch {} };

  // Complete when SW / mitm notifies readiness
  window.addEventListener('message', (ev) => {
    const msg = ev && ev.data;
    if (typeof msg === 'string' && msg.indexOf('streamsaver/ready') === 0) {
      markReady();
    }
  });

  const ensureOnce = () => {
    try {
      const inject = () => {
        if (document.__ffl_mitm_iframe__) { markReady(); return; }
        const iframe = document.createElement('iframe');
        iframe.src = MITM_URL;
        iframe.style.cssText = 'position:fixed;left:-9999px;top:-9999px;width:1px;height:1px;opacity:0;pointer-events:none;';
        iframe.addEventListener('load', () => markReady(), { once: true });
        (document.body || document.documentElement).appendChild(iframe);
        document.__ffl_mitm_iframe__ = iframe;
      };
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', inject, { once: true });
      } else {
        queueMicrotask(inject);
      }
    } catch { markReady(); }
  };

  // Prefetch early, non-blocking
  try {
    const link = document.createElement('link');
    link.rel = 'prefetch';
    link.href = MITM_URL;
    (document.head || document.documentElement).appendChild(link);
  } catch {}

  ensureOnce();
})();
"""

        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {"source": script})
        print(f"[Test] Pre-warm StreamSaver mitm iframe and service worker for Jenkins Injected.")

    def _downloadWithBrowser(self, driver, shareLink, downloadDir, expectedFilename, disableFallback=False):
        """Download file using the specified browser driver"""
        try:
            targetUrl = self._withBrowserFallbackDisabled(shareLink) if disableFallback else shareLink

            if 'JENKINS_HOME' in os.environ and isinstance(driver, uc.Chrome):
                # Inject JavaScript patches before page navigation to fix Chrome headless + StreamSaver race condition
                # These scripts must be injected via CDP before the page loads to take effect
                # Note: DataChannel delay patch is currently disabled as the other two patches are sufficient
                if self.originalFileSize > self.USE_BLOB_THRESHOLD: # Only patch if use StreamSaver
                    # Uncomment if needed: self._injectWebRTCDataChannelDelayPatch(driver)
                    self._injectPerformanceTimelineMonitor(driver)
                    self._injectStreamSaverMitmPrewarm(driver)

            print(f"[Test] Navigating to: {targetUrl}")
            driver.get(targetUrl)

            # Drain the CDP performance log before calling execute_script.
            # Network.enable floods the buffer with loadingFailed events during page load;
            # when the buffer is large Chrome fails to serialize the CDP response for
            # execute_script with "CBOR: stack limit exceeded".
            if self._isChromeDriver(driver):
                try:
                    driver.get_log('performance')
                except Exception:
                    pass

            WebDriverWait(driver,
                          10).until(lambda driver: driver.execute_script("return document.readyState") == "complete")

            # Attach console mirror for Firefox (Chrome uses native get_log)
            try:
                caps = driver.capabilities
                if 'firefox' in caps.get('browserName', '').lower():
                    self._attachConsoleMirror(driver)
            except Exception:
                pass

            print("[Test] Waiting for automatic download to start...")

            downloadedFile = self._waitForDownload(downloadDir, expectedFilename, driver=driver)

            # Print with encoding handling for Windows console
            try:
                print(f"[Test] Download completed successfully: {downloadedFile}")
            except UnicodeEncodeError:
                print(f"[Test] Download completed successfully: <contains unicode characters>")

            return downloadedFile

        except TimeoutException:
            raise Exception("Timeout waiting for download to complete")
        except Exception as e:
            raise Exception(f"Download failed: {e}")
