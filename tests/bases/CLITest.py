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
import time
import unittest
import subprocess
import json
import sys
import zipfile
import tempfile

import requests

from unittest import mock
from urllib.parse import urlparse

from bases.CLI import DEFAULT_AUTH_USER_NAME, ShareCLIArgumentAdapter, configureCLIParser, handleProxyArgument
from bases.Settings import DEFAULT_UPLOAD_DURATION
from bases.tunnels.Web import WebTunnelCandidate
from ..CorePatched import DirectEgressBlocker
from ..CoreTestBase import FastFileLinkTestBase, LOCAL_TEST_SERVER_URL
from ..ProxyTestServer import LocalTunnelProxy


class ShareCLIArgumentAdapterTest(unittest.TestCase):
    """Unit tests for ShareRequest-backed share CLI argument registration."""

    def testShareArgsParseIntoExpectedFields(self):
        parser, _globalsParent, _commandNames, _shareSubparser = configureCLIParser()

        args = parser.parse_args([
            'share',
            'demo.txt',
            '--name', 'renamed.txt',
            '--upload',
            '--alias', 'demo-alias',
            '--receipt-confirm',
            '--recipient-auth', 'pickup',
            '--pickup-code', '123456',
            '--qr', 'qr.png',
            '--disable-clipboard',
        ])

        self.assertEqual(args.file, ['demo.txt'])
        self.assertEqual(args.fileName, 'renamed.txt')
        self.assertEqual(args.upload, DEFAULT_UPLOAD_DURATION)
        self.assertEqual(args.alias, 'demo-alias')
        self.assertEqual(args.receiptConfirm, '')
        self.assertEqual(args.recipientAuth, 'pickup')
        self.assertEqual(args.pickupCode, '123456')
        self.assertEqual(args.qr, 'qr.png')
        self.assertTrue(args.disableClipboard)

    def testCreateDaemonShareConfigIncludesOnlyShareOptions(self):
        parser, _globalsParent, _commandNames, shareSubparser = configureCLIParser()

        args = parser.parse_args([
            '--cli',
            '--log-level', 'INFO',
            'share',
            'demo.txt',
            '--name', 'renamed.txt',
            '--alias', 'daemon-alias',
            '--recipient-auth', 'pickup',
            '--pickup-code', '123456',
        ])
        shareConfig = ShareCLIArgumentAdapter.createDaemonShareConfig(args, shareSubparser)

        self.assertEqual(shareConfig['file'], ['demo.txt'])
        self.assertEqual(shareConfig['fileName'], 'renamed.txt')
        self.assertEqual(shareConfig['alias'], 'daemon-alias')
        self.assertEqual(shareConfig['recipientAuth'], 'pickup')
        self.assertEqual(shareConfig['pickupCode'], '123456')
        self.assertNotIn('cli', shareConfig)
        self.assertNotIn('command', shareConfig)
        self.assertNotIn('logLevel', shareConfig)


class ProxyArgumentTest(unittest.TestCase):
    """The tunnel proxy comes from --proxy, else from the standard proxy
    environment variables that requests already honours."""

    PROXY_ENV_VARS = ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy')

    def _resolveProxyConfig(self, proxyArgument=None, **environment):
        with mock.patch.dict(os.environ):
            for name in self.PROXY_ENV_VARS:
                os.environ.pop(name, None)
            os.environ.update(environment)

            result = handleProxyArgument(proxyArgument, {'exitCode': None, 'proxyConfig': None})
            return result['proxyConfig'], dict(os.environ)

    def testEnvironmentHTTPSProxyBecomesTunnelProxy(self):
        proxyConfig, _environment = self._resolveProxyConfig(HTTPS_PROXY='http://alice:secret@10.0.0.8:3128')

        self.assertIsNotNone(proxyConfig)
        self.assertEqual('http', proxyConfig['type'])
        self.assertEqual(('10.0.0.8', 3128), (proxyConfig['host'], proxyConfig['port']))
        self.assertEqual(('alice', 'secret'), (proxyConfig['username'], proxyConfig['password']))

    def testSchemelessEnvironmentProxyIsHTTP(self):
        proxyConfig, _environment = self._resolveProxyConfig(HTTPS_PROXY='10.0.0.8:3128')

        self.assertIsNotNone(proxyConfig)
        self.assertEqual('http', proxyConfig['type'])

    def testEnvironmentProxyLeavesNoProxyUntouched(self):
        _proxyConfig, environment = self._resolveProxyConfig(HTTPS_PROXY='http://10.0.0.8:3128', NO_PROXY='corp.local')

        self.assertEqual('corp.local', environment['NO_PROXY'])

    def testExplicitProxyOverridesEnvironment(self):
        proxyConfig, _environment = self._resolveProxyConfig('socks5://127.0.0.1:9050', HTTPS_PROXY='http://10.0.0.8:3128')

        self.assertEqual('socks5', proxyConfig['type'])
        self.assertEqual(9050, proxyConfig['port'])


class ProxyEndToEndTestBase(FastFileLinkTestBase):
    """Shares from a sandbox whose only way out is a local proxy: the FFL
    process may not open any direct non-loopback TCP connection (see
    tests/CorePatched.py DirectEgressBlocker), so the share link only appears
    if tunnel selection *and* the tunnel itself go through the proxy."""

    INTERCEPT_TLS = False

    def setUp(self):
        super().setUp()
        self.proxy = LocalTunnelProxy(interceptTLS=self.INTERCEPT_TLS).start()

    def tearDown(self):
        super().tearDown()
        self.proxy.stop()

    def _shareThroughProxy(self, preferredTunnel, proxyURL=None, extraEnvVars=None):
        envVars = {DirectEgressBlocker.ENV_VAR: 'True', 'FFL_TUNNEL_SOCKS5': ''}
        envVars.update(extraEnvVars or {})
        extraArgs = ['--proxy', proxyURL] if proxyURL else None

        shareLink = self._startFastFileLink(
            p2p=True, extraArgs=extraArgs, extraEnvVars=envVars, preferredTunnel=preferredTunnel, timeout=90
        )

        downloadedFilePath = self._getDownloadedFilePath()
        self.downloadFileWithRequests(shareLink, downloadedFilePath)
        self._verifyDownloadedFile(downloadedFilePath)
        return urlparse(shareLink).hostname

    def _assertRelayDialedThroughProxy(self, relayHost):
        # The latency race probes each candidate once; any further CONNECT is the tunnel itself.
        connectCount = self.proxy.targets.count((relayHost, 443))
        self.assertGreater(
            connectCount, 1, f"{relayHost} was not dialed through the proxy beyond its latency probe: "
            f"{self.proxy.targets}"
        )

    def _assertBoreTunnelProxied(self, linkHost):
        # A bore link is https://<publicPort>.<domain>/ and its control connection dials 0.<domain>.
        self._assertRelayDialedThroughProxy('0.' + linkHost.split('.', 1)[1])


class TunnelProxyEndToEndTest(ProxyEndToEndTestBase):
    """A pass-through proxy: TLS stays end to end between FFL and the relay."""

    def testHTTPProxyCarriesBoreTunnel(self):
        linkHost = self._shareThroughProxy('default:tcp', proxyURL=self.proxy.httpURL)

        self._assertBoreTunnelProxied(linkHost)

    def testHTTPProxyCarriesWebTunnel(self):
        linkHost = self._shareThroughProxy('default:web', proxyURL=self.proxy.httpURL)

        self.assertIn(linkHost, WebTunnelCandidate.WEB_DOMAINS)
        self._assertRelayDialedThroughProxy(linkHost)

    def testHTTPProxyPrefersWebTunnelByDefault(self):
        linkHost = self._shareThroughProxy('default', proxyURL=self.proxy.httpURL)

        self.assertIn(linkHost, WebTunnelCandidate.WEB_DOMAINS)
        self._assertRelayDialedThroughProxy(linkHost)

    def testSocks5ProxyCarriesBoreTunnel(self):
        linkHost = self._shareThroughProxy('default:tcp', proxyURL=self.proxy.socks5URL)

        self._assertBoreTunnelProxied(linkHost)

    def testEnvironmentHTTPSProxyCarriesBoreTunnel(self):
        environment = {
            'HTTPS_PROXY': self.proxy.httpURL,
            'HTTP_PROXY': self.proxy.httpURL,
            'NO_PROXY': 'localhost,127.0.0.1',
        }
        linkHost = self._shareThroughProxy('default:tcp', extraEnvVars=environment)

        self._assertBoreTunnelProxied(linkHost)


class InterceptingProxyEndToEndTest(ProxyEndToEndTestBase):
    """A TLS-intercepting proxy, as in many corporate networks and AI sandboxes:
    it re-signs every certificate with its own CA. The environment trusts that
    CA through REQUESTS_CA_BUNDLE (which `requests`, i.e. FFL's API calls,
    honours), so the tunnel's TLS must trust it too -- without ever disabling
    certificate verification."""

    INTERCEPT_TLS = True

    def _shareThroughInterceptingProxy(self, preferredTunnel):
        environment = {
            'HTTPS_PROXY': self.proxy.httpURL,
            'HTTP_PROXY': self.proxy.httpURL,
            'NO_PROXY': 'localhost,127.0.0.1',
            'REQUESTS_CA_BUNDLE': self.proxy.caCertPath,
        }
        return self._shareThroughProxy(preferredTunnel, extraEnvVars=environment)

    def testInterceptingProxyCarriesWebTunnelWhenItsCAIsTrusted(self):
        linkHost = self._shareThroughInterceptingProxy('default:web')

        self.assertIn(linkHost, WebTunnelCandidate.WEB_DOMAINS)
        self._assertRelayDialedThroughProxy(linkHost)

    def testInterceptingProxyCarriesBoreTunnelWhenItsCAIsTrusted(self):
        linkHost = self._shareThroughInterceptingProxy('default:tcp')

        self._assertBoreTunnelProxied(linkHost)


class CLITest(FastFileLinkTestBase):
    """Test class for CLI-specific features like --max-downloads and --timeout."""

    def testCLIWithMaxDownloads(self):
        """Test the --max-downloads feature with 1 download."""
        extraArgs = ["--max-downloads", "1"]
        shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

        # Download the file once
        downloadedFilePath = self._getDownloadedFilePath("max_downloads_test.bin")
        self.downloadFileWithRequests(shareLink, downloadedFilePath)
        self._verifyDownloadedFile(downloadedFilePath)

        # The server should shut down after one download
        self._assertProcessTerminated(timeout=15)
        self._assertTerminationMessage("Maximum downloads (1) reached. Shutting down server.")

    def testCLIWithMaxDownloadsMultiple(self):
        """Test the --max-downloads feature with 3 downloads."""
        extraArgs = ["--max-downloads", "3"]
        shareLink = self._startAndGetShareLink(extraArgs=extraArgs)
        print(f'[Test] Link: {shareLink}')

        # Wait longer for server to be fully ready after tunnel establishment
        time.sleep(3)

        # Download the file three times with longer delays for tunnel stability
        for i in range(3):
            downloadedFilePath = self._getDownloadedFilePath(f"max_downloads_test_{i+1}.bin")
            self.downloadFileWithRequests(shareLink, downloadedFilePath)
            self._verifyDownloadedFile(downloadedFilePath)
            print(f"[Test] Completed download {i+1}/3")

        # The server should shut down after three downloads
        self._assertProcessTerminated(timeout=15)
        self._assertTerminationMessage("Maximum downloads (3) reached. Shutting down server.")

    def testCLIWithTimeout(self):
        """Test the --timeout feature with 5 seconds."""
        extraArgs = ["--timeout", "5"]
        shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

        # Wait longer than the timeout duration
        print("[Test] Waiting for timeout to trigger...")
        time.sleep(7) # Wait a bit longer than the timeout

        # The server should have shut down due to the timeout
        self._assertProcessTerminated(timeout=5)
        self._assertTerminationMessage("Timeout (5 seconds) reached. Shutting down server.")

    def testCLIWithTimeoutShorter(self):
        """Test the --timeout feature with 3 seconds."""
        extraArgs = ["--timeout", "3"]
        shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

        # Wait longer than the timeout duration
        print("[Test] Waiting for shorter timeout to trigger...")
        time.sleep(5) # Wait a bit longer than the timeout

        # The server should have shut down due to the timeout
        self._assertProcessTerminated(timeout=3)
        self._assertTerminationMessage("Timeout (3 seconds) reached. Shutting down server.")

    def testCLIWithLogFile(self):
        """--log-file keeps DEBUG logs out of the terminal while the share still works."""
        logPath = os.path.join(self.tempDir, "ffl-sender.log")
        extraArgs = ["--log-level", "DEBUG", "--log-file", logPath, "--max-downloads", "1"]
        shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

        downloadedFilePath = self._getDownloadedFilePath("log_file_test.bin")
        self.downloadFileWithRequests(shareLink, downloadedFilePath)
        self._verifyDownloadedFile(downloadedFilePath)
        self._assertProcessTerminated(timeout=15)

        combinedOutput = self._updateCapturedOutput(self.outputCapture)
        self.assertIn(shareLink, combinedOutput)
        self.assertNotIn("[DEBUG]", combinedOutput)
        with open(logPath, encoding="utf-8") as f:
            logText = f.read()
        self.assertIn("Logging level set to DEBUG", logText)
        self.assertIn("[DEBUG]", logText)

    def _startAndGetShareLink(self, extraArgs=None):
        """Helper to start the process and get the share link using _startFastFileLink"""
        # Setup output capture for later termination message checking
        self.outputCapture = {}
        return self._startFastFileLink(p2p=True, extraArgs=extraArgs, captureOutputIn=self.outputCapture)

    def _assertProcessTerminated(self, timeout=10):
        """Wait for the process to terminate and assert it has stopped"""
        if not self.coreProcess:
            return

        startTime = time.time()
        while time.time() - startTime < timeout:
            if self.coreProcess.poll() is not None:
                print(f"[Test] Process terminated with exit code: {self.coreProcess.returncode}")
                return
            time.sleep(0.5)

        self.fail(f"Process did not terminate within {timeout} seconds")

    def _assertTerminationMessage(self, expectedMessage):
        """Assert that the process output contains the expected termination message"""
        if not self.coreProcess:
            return

        # Ensure the process has finished
        self.coreProcess.wait(timeout=5)

        # Use the generic output capture pattern
        combinedOutput = ""
        if hasattr(self, 'outputCapture') and self.outputCapture:
            combinedOutput = self._updateCapturedOutput(self.outputCapture)

        # Fallback to direct log file reading for backwards compatibility
        if not combinedOutput and self.procLogPath and os.path.exists(self.procLogPath):
            try:
                with open(self.procLogPath, "r", encoding="utf-8", errors="replace") as lf:
                    combinedOutput = lf.read()
            except Exception as e:
                print(f"[Test] Failed to read process log file: {e}")

        safeOutput = self._getConsoleSafeText(combinedOutput)
        print(f"[Test] Process output: {safeOutput}")

        if expectedMessage not in combinedOutput:
            self.fail(f"Expected termination message '{expectedMessage}' not found in output: {combinedOutput}")

    def _verifyAuthInOutput(self, combinedOutput, username, password):
        """Verify authentication is enabled with correct username and password is NOT shown"""
        self.assertIn(f"Authentication enabled - Username: {username}", combinedOutput)
        self.assertNotIn(password, combinedOutput) # Password should not be shown
        print(f"[Test] [OK] Authentication enabled for user '{username}' (password hidden)")

    def _verifyHttpBasicAuth(self, shareLink, username, password, downloadPath):
        """
        Comprehensive HTTP Basic Auth verification:
        1. Test unauthenticated request (expect 401)
        2. Test wrong credentials (expect 401)
        3. Test correct credentials (expect 200)
        4. Verify downloaded file integrity
        """
        # Test 1: No credentials
        print("[Test] Test 1/3: Unauthenticated request (should fail)...")
        response = requests.get(shareLink, allow_redirects=True, timeout=30)
        self.assertEqual(
            response.status_code, 401, f"Expected 401 Unauthorized without credentials, got {response.status_code}"
        )
        print("[Test] [OK] Unauthenticated request correctly rejected with 401")

        # Test 2: Wrong credentials
        print("[Test] Test 2/3: Wrong credentials (should fail)...")
        response = requests.get(shareLink, auth=("wronguser", "wrongpass"), allow_redirects=True, timeout=30)
        self.assertEqual(
            response.status_code, 401, f"Expected 401 Unauthorized with wrong credentials, got {response.status_code}"
        )
        print("[Test] [OK] Wrong credentials correctly rejected with 401")

        # Test 3: Correct credentials
        print("[Test] Test 3/3: Correct credentials (should succeed)...")
        response = requests.get(shareLink, auth=(username, password), stream=True, timeout=30)
        self.assertEqual(
            response.status_code, 200, f"Expected 200 OK with correct credentials, got {response.status_code}"
        )
        print("[Test] [OK] Authenticated request succeeded with 200 OK")

        # Save and verify the downloaded file
        with open(downloadPath, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)

        self._verifyDownloadedFile(downloadPath)
        print("[Test] [OK] Downloaded file integrity verified")

    def _tryDownloadUploadedFile(self, shareLink, username, password):
        """
        Try to download uploaded file - handles both scenarios:
        - Remote server requires auth (returns 401, retry with credentials)
        - Remote server doesn't require auth (returns 200)
        """
        print("[Test] Attempting to download uploaded file...")
        try:
            response = requests.get(shareLink, timeout=30, allow_redirects=True)

            if response.status_code == 401:
                # Remote server requires authentication
                print("[Test] Remote server requires authentication, retrying with credentials...")
                response = requests.get(shareLink, auth=(username, password), timeout=30, allow_redirects=True)
                self.assertEqual(
                    response.status_code, 200, f"Expected 200 OK with credentials, got {response.status_code}"
                )
                print("[Test] [OK] Download with authentication succeeded")
            elif response.status_code == 200:
                print("[Test] [OK] Download succeeded (remote server may not require auth)")
            else:
                self.fail(f"Unexpected status code: {response.status_code}")

            # Verify we got file content
            self.assertGreater(len(response.content), 0, "Downloaded file should not be empty")
            print(f"[Test] [OK] Downloaded {len(response.content)} bytes")

        except requests.exceptions.RequestException as e:
            print(f"[Test] Warning: Could not download from remote server: {e}")
            # This is acceptable - upload test is primarily about verifying auth flags work

    def _verifyCustomNameInJson(self, expectedName):
        """
        Verify custom filename appears in JSON output.

        Args:
            expectedName: Expected value for content_name field

        Returns:
            The full JSON output dictionary
        """
        with open(self.jsonOutputPath, 'r') as f:
            jsonOutput = json.load(f)

        print(f"[Test] JSON output: {jsonOutput}")

        self.assertIn("content_name", jsonOutput, "JSON output should contain 'content_name' field")
        self.assertEqual(
            jsonOutput["content_name"], expectedName, f"Expected custom filename '{expectedName}' in JSON output"
        )

        return jsonOutput

    def _runCommandAndGetOutput(self, extraArgs):
        """
        Helper to run CLI command and capture output (for tests that only check messages).

        This is a simplified wrapper around _startFastFileLink that:
        1. Ignores the share link (we only care about output)
        2. Waits for process to terminate naturally or forces termination
        3. Returns the captured output text

        Used for tests that just check output messages (auth, alias, etc.)
        """
        outputCapture = {}

        # Try to start FastFileLink and capture output
        # For tests that check output only, we don't care if JSON creation fails
        try:
            self._startFastFileLink(p2p=True, extraArgs=extraArgs, captureOutputIn=outputCapture)
        except Exception as e:
            # Process may have terminated early (e.g., auth error) - that's expected
            print(f"[Test] Process terminated early (expected for output-only tests): {e}")

        # Wait for process to terminate or force termination
        if self.coreProcess and self.coreProcess.poll() is None:
            print("[Test] Process still running, waiting for completion...")
            try:
                self._assertProcessTerminated(timeout=15)
            except AssertionError:
                print("[Test] Forcing termination...")
                self.coreProcess.terminate()
                try:
                    self.coreProcess.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.coreProcess.kill()
                    self.coreProcess.wait()

        # Get captured output (captureOutputIn was set up in _startFastFileLink)
        # _updateCapturedOutput handles flushing and reading from the log file
        output = self._updateCapturedOutput(outputCapture)
        if output:
            print(f"[Test] Captured output length: {len(output)} chars")

        return output

    def _runUploadPromptCommand(self, userInput=None, extraArgs=None, extraEnvVars=None, timeout=120):
        """Run upload mode with interactive stdin support against the local test server."""
        self._provisionLocalTestServerCredential()
        testServerProcess = self._startTestServer()
        coreScriptPath = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "CorePatched.py"))

        args = [
            "--cli", "share", self.testFilePath, "--json", self.jsonOutputPath,
            "--upload", "3 hours"
        ]
        if extraArgs:
            args.extend(extraArgs)

        try:
            return self._runCoreCommand(
                args,
                commandPrefix=[sys.executable, coreScriptPath],
                extraEnvVars={
                    'PYTHONUNBUFFERED': '1',
                    'FILESHARE_TEST': LOCAL_TEST_SERVER_URL,
                    **(extraEnvVars or {}),
                },
                stdin=subprocess.PIPE,
                inputData=userInput,
                timeout=timeout,
            )
        finally:
            self._stopTestServer(testServerProcess)

    def testCLIAuthPasswordOnly(self):
        """Test --auth-password enables auth with default username 'ffl'."""
        extraArgs = ["--auth-password", "secret123", "--timeout", "5"]

        print(f"[Test] Testing auth with password only")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Should show auth enabled with username 'ffl' but NOT show password
        self.assertIn(f"Authentication enabled - Username: {DEFAULT_AUTH_USER_NAME}", combinedOutput)
        self.assertNotIn("secret123", combinedOutput) # Password should not be shown

    def testCLIAuthUserAndPassword(self):
        """Test --auth-user and --auth-password work together."""
        extraArgs = ["--auth-user", "admin", "--auth-password", "mypass", "--timeout", "5"]

        print(f"[Test] Testing auth with user and password")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Should show auth enabled with custom username but NOT show password
        self.assertIn("Authentication enabled - Username: admin", combinedOutput)
        self.assertNotIn("mypass", combinedOutput) # Password should not be shown

    def testCLIAuthUserOnlyError(self):
        """Test --auth-user without --auth-password shows error."""
        extraArgs = ["--auth-user", "admin"]

        print(f"[Test] Testing auth user only (should fail)")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Should show error message
        self.assertIn("Error: --auth-user requires --auth-password", combinedOutput)
        self.assertIn("Use --auth-password to enable authentication", combinedOutput)

    def testCLINoAuthNormal(self):
        """Test no auth arguments work normally without auth messages."""
        extraArgs = ["--timeout", "5"]

        print(f"[Test] Testing no auth (normal operation)")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Should NOT show any auth messages
        self.assertNotIn("Authentication enabled", combinedOutput)

    def testCLIEnvPasswordOnly(self):
        """Test FFL_AUTH_PASSWORD environment variable enables auth with default username."""
        extraArgs = ["--timeout", "5"]

        # Set environment variable
        originalEnvVar = self._setTestEnvVar("FFL_AUTH_PASSWORD", "envpass123")

        try:
            print(f"[Test] Testing auth with FFL_AUTH_PASSWORD environment variable only")
            combinedOutput = self._runCommandAndGetOutput(extraArgs)

            print(f"[Test] Process output: {combinedOutput}")

            # Should show auth enabled with default username but NOT show password
            self.assertIn(f"Authentication enabled - Username: {DEFAULT_AUTH_USER_NAME}", combinedOutput)
            self.assertNotIn("envpass123", combinedOutput) # Password should not be shown
        finally:
            self._restoreTestEnvVar("FFL_AUTH_PASSWORD", originalEnvVar)

    def testCLIEnvPasswordWithAuthUser(self):
        """Test FFL_AUTH_PASSWORD environment variable with --auth-user flag."""
        extraArgs = ["--auth-user", "customuser", "--timeout", "5"]

        # Set environment variable
        originalEnvVar = self._setTestEnvVar("FFL_AUTH_PASSWORD", "envpass456")

        try:
            print(f"[Test] Testing auth with FFL_AUTH_PASSWORD env var and --auth-user")
            combinedOutput = self._runCommandAndGetOutput(extraArgs)

            print(f"[Test] Process output: {combinedOutput}")

            # Should show auth enabled with custom username but NOT show password
            self.assertIn("Authentication enabled - Username: customuser", combinedOutput)
            self.assertNotIn("envpass456", combinedOutput) # Password should not be shown
        finally:
            self._restoreTestEnvVar("FFL_AUTH_PASSWORD", originalEnvVar)

    def testCLICLIPasswordOverridesEnvVar(self):
        """Test that --auth-password CLI flag overrides FFL_AUTH_PASSWORD environment variable."""
        extraArgs = ["--auth-password", "clipass789", "--timeout", "5"]

        # Set environment variable (should be ignored when CLI flag is present)
        originalEnvVar = self._setTestEnvVar("FFL_AUTH_PASSWORD", "envpass999")

        try:
            print(f"[Test] Testing CLI password overrides environment variable")
            combinedOutput = self._runCommandAndGetOutput(extraArgs)

            print(f"[Test] Process output: {combinedOutput}")

            # Should show auth enabled (CLI password takes precedence)
            self.assertIn(f"Authentication enabled - Username: {DEFAULT_AUTH_USER_NAME}", combinedOutput)
            # Neither password should appear in output
            self.assertNotIn("clipass789", combinedOutput)
            self.assertNotIn("envpass999", combinedOutput)
        finally:
            self._restoreTestEnvVar("FFL_AUTH_PASSWORD", originalEnvVar)

    def testCLIEnvPasswordWithEmptyValue(self):
        """Test that empty FFL_AUTH_PASSWORD environment variable doesn't enable auth."""
        extraArgs = ["--timeout", "5"]

        # Set empty environment variable
        originalEnvVar = self._setTestEnvVar("FFL_AUTH_PASSWORD", "")

        try:
            print(f"[Test] Testing empty FFL_AUTH_PASSWORD environment variable")
            combinedOutput = self._runCommandAndGetOutput(extraArgs)

            print(f"[Test] Process output: {combinedOutput}")

            # Should NOT show any auth messages (empty password doesn't enable auth)
            self.assertNotIn("Authentication enabled", combinedOutput)
        finally:
            self._restoreTestEnvVar("FFL_AUTH_PASSWORD", originalEnvVar)

    def testForceRelayFreeUserDisablesWebRTC(self):
        """Test --force-relay for free users disables WebRTC via JavaScript (soft disable)."""
        extraArgs = ["--force-relay", "--timeout", "10"]

        # Set Free user level for this test
        originalFreeLevel = self._setTestEnvVar("FREE_USER_LEVEL", "Free")

        try:
            # Start server and get share link
            shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

            # Extract base URL and UID from share link
            parsed = urlparse(shareLink)
            baseUrl = f"{parsed.scheme}://{parsed.netloc}"
            uid = parsed.path.lstrip('/')

            # Request the HTML page like a browser would - use User-Agent header
            # This prevents redirect to /download and gets us the actual HTML page
            htmlUrl = f"{baseUrl}/{uid}/static/index.html"
            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}

            print(f"[Test] Requesting HTML from: {htmlUrl}")
            response = requests.get(htmlUrl, headers=headers)
            self.assertEqual(response.status_code, 200, "Expected 200 OK for HTML page")

            htmlContent = response.text

            # For free users with --force-relay, the HTML should contain DISABLE_WEBRTC = true
            # This is a soft disable - browser won't attempt WebRTC
            self.assertIn(
                "const DISABLE_WEBRTC = true;", htmlContent,
                "Expected DISABLE_WEBRTC = true in HTML for free user with --force-relay"
            )

            print("[Test] PASS: Free user with --force-relay: DISABLE_WEBRTC = true in HTML")

        finally:
            self._restoreTestEnvVar("FREE_USER_LEVEL", originalFreeLevel)

    def testForceRelayStandardUserBlocksOfferEndpoint(self):
        """Test --force-relay for Standard/Plus users blocks /offer endpoint with 403 (hard enforce)."""
        extraArgs = ["--force-relay", "--timeout", "10"]

        # Set Standard user level - should enforce at server level
        originalFreeLevel = self._setTestEnvVar("FREE_USER_LEVEL", "Standard")

        try:
            # Start server and get share link
            shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

            # Extract base URL and UID from share link
            # Example: https://domain.com/uid -> base: https://domain.com, uid: uid
            parsed = urlparse(shareLink)
            baseUrl = f"{parsed.scheme}://{parsed.netloc}"
            uid = parsed.path.lstrip('/')

            # Try to request /offer endpoint (what browser does for WebRTC)
            offerUrl = f"{baseUrl}/{uid}/offer"
            print(f"[Test] Requesting {offerUrl}")

            response = requests.get(offerUrl)

            # For licensed users with --force-relay, server should return 403 Forbidden
            # This is hard enforcement - server blocks WebRTC offer creation
            self.assertEqual(
                response.status_code, 403,
                f"Expected 403 Forbidden for /offer endpoint with --force-relay, got {response.status_code}"
            )

            # Check error message contains policy information
            errorText = response.text
            self.assertIn(
                "disabled by server policy", errorText.lower(), "Expected error message to mention server policy"
            )

            print("[Test] PASS: Standard user with --force-relay: /offer returns 403 Forbidden")

        finally:
            self._restoreTestEnvVar("FREE_USER_LEVEL", originalFreeLevel)

    def testAliasBasic(self):
        """Test --alias creates a link with the specified alias."""
        alias = "cooltest"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        print(f"[Test] Testing --alias {alias}")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Check that the alias appears in the generated URL
        self.assertIn(f"/{alias}", combinedOutput, f"Expected alias '{alias}' to appear in the sharing URL")

        # Should not contain auth messages since no auth is configured
        self.assertNotIn("HTTP Basic Auth", combinedOutput)

    def testAliasWithOtherArguments(self):
        """Test --alias works with other CLI arguments like --max-downloads."""
        alias = "testdownloads"
        extraArgs = ["--alias", alias, "--max-downloads", "1"]
        shareLink = self._startAndGetShareLink(extraArgs=extraArgs)

        print(f"[Test] Testing --alias {alias} with --max-downloads")

        # Verify alias is in the share link
        self.assertIn(f"/{alias}", shareLink, f"Expected alias '{alias}' to appear in the sharing URL")

        # Download the file once to verify functionality still works
        downloadedFilePath = self._getDownloadedFilePath("alias_max_downloads_test.bin")
        self.downloadFileWithRequests(shareLink, downloadedFilePath)
        self._verifyDownloadedFile(downloadedFilePath)

        # The server should shut down after one download
        self._assertProcessTerminated(timeout=15)
        self._assertTerminationMessage("Maximum downloads (1) reached. Shutting down server.")

    def testAliasWithAuth(self):
        """Test --alias works with authentication arguments."""
        alias = "securetest"
        extraArgs = ["--alias", alias, "--auth-password", "testpass123", "--timeout", "5"]

        print(f"[Test] Testing --alias {alias} with authentication")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Check that the alias appears in the generated URL
        self.assertIn(f"/{alias}", combinedOutput, f"Expected alias '{alias}' to appear in the sharing URL")

        # Should contain auth messages since auth is configured
        self.assertIn("Authentication enabled", combinedOutput)

    def testAliasSpecialCharacters(self):
        """Test --alias with various characters (letters, numbers, common symbols)."""
        alias = "test123-cool_alias"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        print(f"[Test] Testing --alias with special characters: {alias}")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Check that the alias appears in the generated URL
        self.assertIn(f"/{alias}", combinedOutput, f"Expected alias '{alias}' to appear in the sharing URL")

    def testAliasWithSpaces(self):
        """Test --alias with spaces (should be URL encoded)."""
        alias = "my cool file"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        print(f"[Test] Testing --alias with spaces: '{alias}'")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Spaces should be URL encoded as %20
        expected_encoded = "my%20cool%20file"
        self.assertIn(
            f"/{expected_encoded}", combinedOutput,
            f"Expected URL-encoded alias '{expected_encoded}' to appear in the sharing URL"
        )

    def testAliasWithPercent(self):
        """Test --alias with percent signs (should be URL encoded)."""
        alias = "test%file"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        print(f"[Test] Testing --alias with percent: '{alias}'")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Percent should be URL encoded as %25
        expected_encoded = "test%25file"
        self.assertIn(
            f"/{expected_encoded}", combinedOutput,
            f"Expected URL-encoded alias '{expected_encoded}' to appear in the sharing URL"
        )

    def testAliasWithQuestion(self):
        """Test --alias with question marks (should be URL encoded)."""
        alias = "what?why"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        print(f"[Test] Testing --alias with question mark: '{alias}'")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Question mark should be URL encoded as %3F
        expected_encoded = "what%3Fwhy"
        self.assertIn(
            f"/{expected_encoded}", combinedOutput,
            f"Expected URL-encoded alias '{expected_encoded}' to appear in the sharing URL"
        )

    def testAliasWithHash(self):
        """Test --alias with hash/fragment signs (should be URL encoded)."""
        alias = "file#1"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        print(f"[Test] Testing --alias with hash: '{alias}'")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Hash should be URL encoded as %23
        expected_encoded = "file%231"
        self.assertIn(
            f"/{expected_encoded}", combinedOutput,
            f"Expected URL-encoded alias '{expected_encoded}' to appear in the sharing URL"
        )

    def testCustomNameWithFile(self):
        """Test --name with a regular file."""
        customName = "custom_report.pdf"
        extraArgs = ["--name", customName, "--timeout", "5"]

        print(f"[Test] Testing --name with file: '{customName}'")

        # Start FastFileLink and wait for JSON output
        shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)

        # Verify custom filename in JSON output
        self._verifyCustomNameInJson(customName)
        print(f"[Test] [OK] Custom filename '{customName}' verified in JSON output")

        # Verify Content-Disposition header in HTTP response
        downloadedFilePath = self._getDownloadedFilePath("custom_name_test")
        self.downloadFileWithRequests(shareLink, downloadedFilePath, expectedFileName=customName)
        print(f"[Test] [OK] Content-Disposition header verified with filename '{customName}'")

    def testCustomNameWithFileNoExtension(self):
        """Test --name with a file without extension."""
        customName = "mydocument"
        extraArgs = ["--name", customName, "--timeout", "5"]

        print(f"[Test] Testing --name with file (no extension): '{customName}'")

        # Start FastFileLink and wait for JSON output
        shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)

        # Verify custom filename in JSON output (should keep as-is for files)
        self._verifyCustomNameInJson(customName)
        print(f"[Test] [OK] Filename '{customName}' kept as-is for file")

    def testCustomNameWithFolder(self):
        """Test --name with a folder (should add .zip extension)."""

        # Create a test folder
        testFolder = os.path.join(self.tempDir, "test_folder")
        os.makedirs(testFolder)
        with open(os.path.join(testFolder, "file.txt"), "w") as f:
            f.write("test content")

        customName = "myarchive.zip"
        extraArgs = ["--name", customName, "--timeout", "5"]

        print(f"[Test] Testing --name with folder: '{customName}'")

        # Temporarily replace testFilePath with folder path
        originalTestFile = self.testFilePath
        originalFileSize = self.originalFileSize
        self.testFilePath = testFolder
        self.originalFileSize = -1 # Folders have dynamic size, so don't check size

        try:
            # Start FastFileLink and wait for JSON output
            shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)

            # Verify custom filename in JSON output
            self._verifyCustomNameInJson(customName)
            print(f"[Test] [OK] Folder custom name '{customName}' verified")
        finally:
            # Restore original test file and size
            self.testFilePath = originalTestFile
            self.originalFileSize = originalFileSize

    def testCustomNameWithFolderNoExtension(self):
        """Test --name with folder without extension (should add .zip)."""

        # Create a test folder
        testFolder = os.path.join(self.tempDir, "test_folder2")
        os.makedirs(testFolder)
        with open(os.path.join(testFolder, "file.txt"), "w") as f:
            f.write("test content")

        customName = "backup"
        expectedName = "backup.zip"
        extraArgs = ["--name", customName, "--timeout", "5"]

        print(f"[Test] Testing --name with folder (no extension): '{customName}'")

        # Temporarily replace testFilePath with folder path
        originalTestFile = self.testFilePath
        originalFileSize = self.originalFileSize
        self.testFilePath = testFolder
        self.originalFileSize = -1 # Folders have dynamic size, so don't check size

        try:
            # Start FastFileLink and wait for JSON output
            shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)

            # Verify .zip extension was added
            self._verifyCustomNameInJson(expectedName)
            print(f"[Test] [OK] Folder name '{customName}' converted to '{expectedName}'")
        finally:
            # Restore original test file and size
            self.testFilePath = originalTestFile
            self.originalFileSize = originalFileSize

    def testCustomNameWithFolderNonZipExtension(self):
        """Test --name with folder with non-zip extension (should append .zip)."""

        # Create a test folder
        testFolder = os.path.join(self.tempDir, "test_folder3")
        os.makedirs(testFolder)
        with open(os.path.join(testFolder, "file.txt"), "w") as f:
            f.write("test content")

        customName = "data.txt"
        expectedName = "data.txt.zip"
        extraArgs = ["--name", customName, "--timeout", "5"]

        print(f"[Test] Testing --name with folder (non-zip extension): '{customName}'")

        # Temporarily replace testFilePath with folder path
        originalTestFile = self.testFilePath
        originalFileSize = self.originalFileSize
        self.testFilePath = testFolder
        self.originalFileSize = -1 # Folders have dynamic size, so don't check size

        try:
            # Start FastFileLink and wait for JSON output
            shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)

            # Verify .zip was appended
            self._verifyCustomNameInJson(expectedName)
            print(f"[Test] [OK] Folder name '{customName}' converted to '{expectedName}'")
        finally:
            # Restore original test file and size
            self.testFilePath = originalTestFile
            self.originalFileSize = originalFileSize

    def testAliasWithUnicode(self):
        """Test --alias with Unicode characters (should be URL encoded)."""
        alias = "测试文件" # Chinese characters meaning "test file"
        extraArgs = ["--alias", alias, "--timeout", "3"]

        aliasForConsole = self._getConsoleSafeText(alias)
        print(f"[Test] Testing --alias with Unicode: '{aliasForConsole}'")
        combinedOutput = self._runCommandAndGetOutput(extraArgs)

        print(f"[Test] Process output: {combinedOutput}")

        # Unicode should be URL encoded
        import urllib.parse
        expected_encoded = urllib.parse.quote(alias, safe='')
        self.assertIn(
            f"/{expected_encoded}", combinedOutput,
            f"Expected URL-encoded alias '{expected_encoded}' to appear in the sharing URL"
        )

    def testCLIAuthWithP2P(self):
        """Test --auth-user and --auth-password work with P2P mode and verify HTTP Basic Auth."""
        username = "p2puser"
        password = "p2ppass123"
        extraArgs = ["--auth-user", username, "--auth-password", password]

        print(f"[Test] Testing HTTP Basic Auth with P2P mode")

        # Start P2P server with authentication
        self.outputCapture = {}
        shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs, captureOutputIn=self.outputCapture)

        # Verify authentication is enabled in output
        combinedOutput = self._updateCapturedOutput(self.outputCapture)
        self._verifyAuthInOutput(combinedOutput, username, password)

        # Verify HTTP Basic Auth works for downloads
        downloadedFilePath = self._getDownloadedFilePath("auth_p2p_test.bin")
        self._verifyHttpBasicAuth(shareLink, username, password, downloadedFilePath)

        print("[Test] PASS: HTTP Basic Authentication works correctly in P2P mode")

    def testCLIAuthWithUpload(self):
        """Test --auth-user and --auth-password work with --upload mode."""
        username = "uploaduser"
        password = "uploadpass123"
        extraArgs = ["--auth-user", username, "--auth-password", password, "--upload"]

        print(f"[Test] Testing auth with upload mode")

        # Start the upload process and get the share link
        outputCapture = {}
        shareLink = self._startFastFileLink(p2p=False, extraArgs=extraArgs, captureOutputIn=outputCapture)

        # Wait for upload to complete
        time.sleep(5)

        # Verify authentication is enabled in output
        combinedOutput = self._updateCapturedOutput(outputCapture)
        self._verifyAuthInOutput(combinedOutput, username, password)

        # Verify upload-related messages appear
        uploadIndicators = ["upload", "Upload", "UPLOAD", shareLink]
        self.assertTrue(
            any(indicator in combinedOutput for indicator in uploadIndicators), "Expected upload-related output in logs"
        )

        # Try to download the uploaded file (remote server may or may not require auth)
        self._tryDownloadUploadedFile(shareLink, username, password)

        print("[Test] PASS: Authentication with upload mode works correctly")

    def testCLIAuthWithUploadPasswordOnly(self):
        """Test --auth-password (default username) works with --upload mode."""
        password = "uploadpass456"
        extraArgs = ["--auth-password", password, "--upload"]

        print(f"[Test] Testing auth (password only) with upload mode")

        # Start the upload process and get the share link
        outputCapture = {}
        shareLink = self._startFastFileLink(p2p=False, extraArgs=extraArgs, captureOutputIn=outputCapture)

        # Wait for upload to complete
        time.sleep(5)

        # Verify authentication is enabled in output
        combinedOutput = self._updateCapturedOutput(outputCapture)
        self._verifyAuthInOutput(combinedOutput, DEFAULT_AUTH_USER_NAME, password)

        # Verify upload-related messages appear
        uploadIndicators = ["upload", "Upload", "UPLOAD", shareLink]
        self.assertTrue(
            any(indicator in combinedOutput for indicator in uploadIndicators), "Expected upload-related output in logs"
        )

        # Try to download the uploaded file (remote server may or may not require auth)
        self._tryDownloadUploadedFile(shareLink, DEFAULT_AUTH_USER_NAME, password)

        print("[Test] PASS: Authentication (default username) with upload mode works correctly")

    def testCLIUploadConfirmPromptAcceptsYes(self):
        """Test upload confirmation prompt appears and accepts interactive yes."""
        output, returnCode = self._runUploadPromptCommand(userInput="yes\n")

        print(f"[Test] Upload confirm output: {output}")
        self.assertEqual(returnCode, 0, f"Expected exit code 0, got {returnCode}")
        self.assertIn("Upload requires", output)
        self.assertIn("Continue with upload?", output)
        self.assertTrue(os.path.exists(self.jsonOutputPath), "Expected upload to complete and write share_info.json")

        with open(self.jsonOutputPath, 'r', encoding='utf-8') as f:
            jsonOutput = json.load(f)
        self.assertIn("link", jsonOutput)
        print("[Test] PASS: Interactive upload confirmation accepted and upload completed")

    def testCLIUploadConfirmWithYesSkipsPrompt(self):
        """Test --yes skips the upload confirmation prompt."""
        output, returnCode = self._runUploadPromptCommand(userInput=None, extraArgs=["--yes"])

        print(f"[Test] --yes output: {output}")
        self.assertEqual(returnCode, 0, f"Expected exit code 0, got {returnCode}")
        self.assertNotIn("Continue with upload?", output)
        self.assertTrue(os.path.exists(self.jsonOutputPath), "Expected upload to complete and write share_info.json")
        print("[Test] PASS: --yes skipped upload confirmation prompt")


class CLIArgumentParsingTest(FastFileLinkTestBase):
    """Lightweight test class for CLI argument parsing behavior - help, version, and error cases"""

    def _runCoreWithArgs(self, args):
        """Helper to run FFL.py with specific arguments and capture output."""
        try:
            return self._runCoreCommand(args, timeout=10)
        except Exception as e:
            return str(e), 1

    def testCLIArgumentsHelpBehavior(self):
        """Test various CLI argument combinations that should show help"""
        testCases = [
            # Only --cli should show help
            (["--cli"], "help", "Only --cli should show help"),

            # No arguments should show help (handled by main())
            ([], "help", "No arguments should show help"),

            # --log-level without other required args should show help
            (["--log-level", "info"], "help", "--log-level info alone should show help"),
            (["--log-level", "debug"], "help", "--log-level debug alone should show help"),

            # --cli with --log-level should show help
            (["--cli", "--log-level", "info"], "help", "--cli --log-level info should show help"),
            (["--cli", "--log-level", "debug"], "help", "--cli --log-level debug should show help"),
            (["--log-level", "debug", "--cli"], "help", "--log-level debug --cli should show help"),

            # Various other incomplete combinations should show help
            (["--timeout", "30"], "help", "--timeout alone should show help"),
            (["--max-downloads", "5"], "help", "--max-downloads alone should show help"),
            (["--port", "8080"], "help", "--port alone should show help"),
            (["--preferred-tunnel", "cloudflare"], "help", "--preferred-tunnel alone should show help"),

            # Multiple incomplete args should still show help
            (["--cli", "--timeout", "30"], "help", "--cli --timeout should show help"),
            (["--log-level", "info", "--timeout", "30"], "help", "--log-level --timeout should show help"),
            (["--cli", "--max-downloads", "5", "--log-level",
              "debug"], "help", "Multiple incomplete args should show help"),
        ]

        for args, expectedBehavior, description in testCases:
            with self.subTest(args=args, description=description):
                output, returnCode = self._runCoreWithArgs(args)

                if expectedBehavior == "help":
                    # Should show help text
                    helpIndicators = [
                        "usage:", # argparse help format
                        "A software that make you share file easier", # description
                        "positional arguments:", # sections of help
                        "optional arguments:",
                        "options:", # newer argparse versions use "options"
                    ]

                    foundHelpIndicator = any(indicator in output.lower() for indicator in helpIndicators)

                    if not foundHelpIndicator:
                        self.fail(f"Expected help output for {args}, but got: {output}")

                    print(f"[OK] {description}: Found help output")

    def testCLIArgumentsVersionBehavior(self):
        """Test --version argument behavior"""
        testCases = [
            # --version alone should show version
            (["--version"], "version", "--version should show version"),

            # --version with other args should still show version (and exit early)
            (["--version", "--cli"], "version", "--version --cli should show version"),
            (["--cli", "--version"], "version", "--cli --version should show version"),
            (["--version", "--log-level", "debug"], "version", "--version --log-level should show version"),
            (["--log-level", "info", "--version"], "version", "--log-level --version should show version"),
        ]

        for args, expectedBehavior, description in testCases:
            with self.subTest(args=args, description=description):
                output, returnCode = self._runCoreWithArgs(args)

                if expectedBehavior == "version":
                    versionIndicators = [
                        "fastfilelink v", # Version string
                        "enabled addons:", # Addons list
                    ]

                    foundVersionIndicator = any(indicator in output.lower() for indicator in versionIndicators)

                    if not foundVersionIndicator:
                        self.fail(f"Expected version output for {args}, but got: {output}")

                    # Should exit with code 0 for version
                    self.assertEqual(returnCode, 0, f"Version command should exit with code 0, got {returnCode}")

                    print(f"[OK] {description}: Found version output")

    def testLogFileReceivesDebugLogsInsteadOfTerminal(self):
        logPath = os.path.join(self.tempDir, 'ffl-cli.log')

        output, returnCode = self._runCoreWithArgs(['--cli', '--log-level', 'DEBUG', '--log-file', logPath, '--version'])

        self.assertEqual(returnCode, 0, output)
        self.assertIn('fastfilelink v', output.lower())
        self.assertNotIn('[DEBUG]', output)
        with open(logPath, encoding='utf-8') as f:
            self.assertIn('Logging level set to DEBUG', f.read())

    def testLogFileWithJSONLoggingConfigIsRejected(self):
        configPath = os.path.join(self.tempDir, 'logging.json')
        with open(configPath, 'w', encoding='utf-8') as f:
            json.dump({'version': 1}, f)

        output, returnCode = self._runCoreWithArgs(
            ['--cli', '--log-level', configPath, '--log-file', os.path.join(self.tempDir, 'ffl.log'), '--version']
        )

        self.assertEqual(returnCode, 1, output)
        self.assertIn('--log-file cannot be combined', output)

    def testCLIArgumentsValidCombinations(self):
        """Test CLI argument combinations that should work (with file argument)"""
        # Create a temporary test file for valid sharing commands
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write("test content")
            tempFileName = f.name

        try:
            validCases = [
                # Valid sharing commands (should not show help, but start sharing)
                ([tempFileName], "start_sharing", "File alone should start sharing"),
                (["--cli", "share", tempFileName], "start_sharing", "--cli share file should start sharing"),
                ([tempFileName, "--timeout", "3"], "start_sharing", "File with timeout should start sharing"),
                (["--cli", "share", tempFileName, "--log-level",
                  "debug"], "start_sharing", "--cli share file --log-level should start sharing"),
                ([tempFileName, "--alias", "testAlias"], "start_sharing", "File with --alias should start sharing"),
                (["--cli", "share", tempFileName, "--alias",
                  "cliTest"], "start_sharing", "--cli share file --alias should start sharing"),
                ([tempFileName, "--alias", "test123", "--timeout",
                  "3"], "start_sharing", "File with --alias and --timeout should start sharing"),

                # Test global option after file argument
                (["--cli", tempFileName, "--log-level", "INFO"], "start_sharing",
                 "--cli file --log-level INFO should start sharing (global option after argument)"),

                # Test --upload without duration value (should auto-insert default duration)
                (["--cli", "--e2ee", "--upload", tempFileName], "start_sharing",
                 "--cli --e2ee --upload file should start sharing (upload before file without value)"),
            ]

            for args, expectedBehavior, description in validCases:
                with self.subTest(args=args, description=description):
                    try:
                        creationFlags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == 'win32' else 0
                        self.coreProcess = self._runCoreCommand(
                            args,
                            wait=False,
                            creationFlags=creationFlags,
                        )

                        # Give it a moment to start
                        time.sleep(2)

                        # Terminate it before it does anything significant
                        process = self.coreProcess
                        process.terminate()
                        try:
                            output, _ = process.communicate(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            output, _ = process.communicate()
                        self.coreProcess = None

                        # Should NOT show help output for valid commands
                        helpIndicators = [
                            "usage:",
                            "positional arguments:",
                            "optional arguments:",
                            "options:",
                        ]

                        foundHelpIndicator = any(indicator in output.lower() for indicator in helpIndicators)

                        if foundHelpIndicator:
                            self.fail(f"Expected valid sharing start for {args}, but got help output: {output}")

                        print(f"[OK] {description}: Did not show help (started normally)")

                    except Exception as e:
                        print(f"[WARN] {description}: Exception during test: {e}")
                        # Don't fail the test for process management issues

        finally:
            # Clean up temp file
            try:
                os.unlink(tempFileName)
            except Exception:
                pass

    def testCLIArgumentsInvalidCombinations(self):
        """Test CLI argument combinations that should show errors"""
        errorCases = [
            # Invalid argument values
            (["--port", "99999"], "error", "--port with invalid value should show error"),
            (["--timeout", "-5"], "error", "--timeout with negative value should show error"),
            (["--max-downloads", "-1"], "error", "--max-downloads with negative value should show error"),
            (["--log-level", "invalid"], "error", "--log-level with invalid value should show error"),

            # Missing required values
            (["--port"], "error", "--port without value should show error"),
            (["--timeout"], "error", "--timeout without value should show error"),
            (["--max-downloads"], "error", "--max-downloads without value should show error"),
            (["--log-level"], "error", "--log-level without value should show error"),
        ]

        for args, expectedBehavior, description in errorCases:
            with self.subTest(args=args, description=description):
                output, returnCode = self._runCoreWithArgs(args)

                if expectedBehavior == "error":
                    # Should show error and non-zero exit code
                    errorIndicators = [
                        "error:",
                        "invalid",
                        "usage:", # argparse shows usage on errors
                    ]

                    foundErrorIndicator = any(indicator in output.lower() for indicator in errorIndicators)

                    if not foundErrorIndicator:
                        self.fail(f"Expected error output for {args}, but got: {output}")

                    # Should exit with non-zero code for errors
                    self.assertNotEqual(
                        returnCode, 0, f"Error command should exit with non-zero code, got {returnCode}"
                    )

                    print(f"[OK] {description}: Found error output with code {returnCode}")


class MultiFileShareTest(FastFileLinkTestBase):
    """Functional tests for sharing multiple files via CLI positional arguments or @filelist.txt."""

    def setUp(self):
        super().setUp()
        self.testFile2 = os.path.join(self.tempDir, "second_file.txt")
        self.testFile3 = os.path.join(self.tempDir, "third_file.bin")
        with open(self.testFile2, 'w', encoding='utf-8') as f:
            f.write("Second test file\n")
        with open(self.testFile3, 'wb') as f:
            f.write(os.urandom(32 * 1024))
        self.originalFileSize = -1

    def _downloadAndVerifyZip(self, shareLink, expectedBasenames, unexpectedBasenames=()):
        """Download the shared ZIP and assert expected filenames are present and unexpected ones absent."""
        downloadedPath = self._getDownloadedFilePath("multi_share.zip")
        self.downloadFileWithRequests(shareLink, downloadedPath)
        self.assertTrue(os.path.exists(downloadedPath), "Downloaded ZIP should exist")
        with zipfile.ZipFile(downloadedPath) as zf:
            basenames = {os.path.basename(name) for name in zf.namelist() if not name.endswith('/')}
            for expected in expectedBasenames:
                self.assertIn(expected, basenames,
                    f"Expected '{expected}' in ZIP contents, got: {sorted(basenames)}")
            for unexpected in unexpectedBasenames:
                self.assertNotIn(unexpected, basenames,
                    f"Unexpected '{unexpected}' in ZIP contents, got: {sorted(basenames)}")

    def _createWildcardDir(self, fileContents):
        """Create a directory holding the given {name: bytes} files and return its path."""
        wildcardDir = os.path.join(self.tempDir, "wildcard_share")
        os.makedirs(wildcardDir)
        for name, content in fileContents.items():
            with open(os.path.join(wildcardDir, name), 'wb') as f:
                f.write(content)

        return wildcardDir

    def _startFastFileLinkWithPattern(self, pattern, **kwargs):
        """Share a literal (unexpanded) wildcard pattern as the first positional argument."""
        savedTestFilePath = self.testFilePath
        self.testFilePath = pattern
        try:
            return self._startFastFileLink(p2p=True, **kwargs)
        finally:
            self.testFilePath = savedTestFilePath

    def testShareWildcardExpandsToMultipleFiles(self):
        """A literal *.txt pattern (no shell expansion) is expanded by FFL itself."""
        wildcardDir = self._createWildcardDir({
            'alpha.txt': b'alpha',
            'beta.txt': b'beta',
            'gamma.bin': b'gamma',
        })

        shareLink = self._startFastFileLinkWithPattern(os.path.join(wildcardDir, '*.txt'))
        self._downloadAndVerifyZip(shareLink, ['alpha.txt', 'beta.txt'], unexpectedBasenames=['gamma.bin'])

    def testShareWildcardCombinedWithExplicitFile(self):
        """A wildcard and an explicit path can be mixed in one command."""
        wildcardDir = self._createWildcardDir({'alpha.txt': b'alpha', 'beta.txt': b'beta'})

        shareLink = self._startFastFileLinkWithPattern(
            os.path.join(wildcardDir, '*.txt'), extraArgs=[self.testFile3]
        )
        self._downloadAndVerifyZip(shareLink, ['alpha.txt', 'beta.txt', os.path.basename(self.testFile3)])

    def testShareWildcardMatchingSingleFileSharesFileDirectly(self):
        """A pattern matching exactly one file is shared as that file, not as a ZIP."""
        wildcardDir = self._createWildcardDir({'only.txt': b'only content', 'other.bin': b'other'})

        shareLink = self._startFastFileLinkWithPattern(os.path.join(wildcardDir, '*.txt'))

        downloadedPath = self._getDownloadedFilePath("only.txt")
        self.downloadFileWithRequests(shareLink, downloadedPath)
        with open(downloadedPath, 'rb') as f:
            self.assertEqual(b'only content', f.read())

    def testShareWildcardWithoutMatchFailsFast(self):
        """A pattern matching nothing is rejected with a clear error and no share link."""
        wildcardDir = self._createWildcardDir({'alpha.bin': b'alpha'})
        pattern = os.path.join(wildcardDir, '*.txt')

        captureOutput = {}
        with self.assertRaises(AssertionError):
            self._startFastFileLinkWithPattern(pattern, captureOutputIn=captureOutput)

        output = self._updateCapturedOutput(captureOutput)
        self.assertIn('no files match pattern', output)
        self.assertIn(pattern, output)

    def testShareMultipleFilesViaArgs(self):
        """Test sharing multiple files as additional CLI positional arguments."""
        extraArgs = [self.testFile2, self.testFile3]
        shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)
        self._downloadAndVerifyZip(shareLink, [
            os.path.basename(self.testFilePath),
            os.path.basename(self.testFile2),
            os.path.basename(self.testFile3),
        ])

    @unittest.skipUnless(os.name == 'nt', "Windows-specific unicode path regression")
    def testShareUnicodeRelativePathsValidationAndTransfer(self):
        """Unicode multi-file CLI input should fail fast for missing files and succeed once files exist."""
        unicodeNames = ["технический", "Портфолио", "продюсер.pdf"]
        unicodeDir = os.path.join(self.tempDir, "unicode_share")
        os.makedirs(unicodeDir)
        expectedPaths = [os.path.join(unicodeDir, name) for name in unicodeNames]
        unicodeEnv = {'PYTHONIOENCODING': 'utf-8'}

        savedTestFilePath = self.testFilePath
        try:
            self.testFilePath = unicodeNames[0]

            captureOutput = {}
            with self.assertRaises(AssertionError):
                self._startFastFileLink(
                    p2p=True,
                    extraArgs=unicodeNames[1:],
                    captureOutputIn=captureOutput,
                    workingDirectory=unicodeDir,
                    extraEnvVars=unicodeEnv
                )
            output = self._updateCapturedOutput(captureOutput)
            for expectedPath in expectedPaths:
                self.assertIn(expectedPath, output)
            self.assertNotIn("/archive/", output)

            with open(expectedPaths[0], 'w', encoding='utf-8') as f:
                f.write("Технический документ\n")
            with open(expectedPaths[1], 'w', encoding='utf-8') as f:
                f.write("Портфолио\n")

            captureOutput = {}
            with self.assertRaises(AssertionError):
                self._startFastFileLink(
                    p2p=True,
                    extraArgs=unicodeNames[1:],
                    captureOutputIn=captureOutput,
                    workingDirectory=unicodeDir,
                    extraEnvVars=unicodeEnv
                )
            output = self._updateCapturedOutput(captureOutput)
            self.assertIn(expectedPaths[2], output)
            self.assertNotIn(expectedPaths[0], output)
            self.assertNotIn(expectedPaths[1], output)
            self.assertNotIn("/archive/", output)

            with open(expectedPaths[2], 'w', encoding='utf-8') as f:
                f.write("Продюсер\n")

            shareLink = self._startFastFileLink(
                p2p=True,
                extraArgs=unicodeNames[1:],
                workingDirectory=unicodeDir,
                extraEnvVars=unicodeEnv
            )
            self._downloadAndVerifyZip(shareLink, unicodeNames)
        finally:
            self.testFilePath = savedTestFilePath

    def testShareMultipleFilesViaFileList(self):
        """Test sharing multiple files via @filelist.txt syntax."""
        fileListPath = os.path.join(self.tempDir, "share_list.txt")
        with open(fileListPath, 'w', encoding='utf-8') as f:
            f.write(self.testFilePath + '\n')
            f.write(self.testFile2 + '\n')
            f.write(self.testFile3 + '\n')

        savedTestFilePath = self.testFilePath
        self.testFilePath = '@' + fileListPath
        try:
            shareLink = self._startFastFileLink(p2p=True)
            self._downloadAndVerifyZip(shareLink, [
                os.path.basename(savedTestFilePath),
                os.path.basename(self.testFile2),
                os.path.basename(self.testFile3),
            ])
        finally:
            self.testFilePath = savedTestFilePath

    def testShareMixedFilesAndFolders(self):
        """Test sharing a mix of files and folders via CLI positional arguments."""
        # Create a folder with nested files
        subDir = os.path.join(self.tempDir, "subdir")
        os.makedirs(subDir)
        nestedFile1 = os.path.join(subDir, "nested_a.txt")
        nestedFile2 = os.path.join(subDir, "nested_b.bin")
        with open(nestedFile1, 'w', encoding='utf-8') as f:
            f.write("Nested file A\n")
        with open(nestedFile2, 'wb') as f:
            f.write(os.urandom(16 * 1024))

        # Share: file1, subdir (folder), file3
        extraArgs = [self.testFile2, subDir]
        shareLink = self._startFastFileLink(p2p=True, extraArgs=extraArgs)

        downloadedPath = self._getDownloadedFilePath("mixed_share.zip")
        self.downloadFileWithRequests(shareLink, downloadedPath)
        self.assertTrue(os.path.exists(downloadedPath), "Downloaded ZIP should exist")

        with zipfile.ZipFile(downloadedPath) as zf:
            allNames = zf.namelist()
            print(f"[Test] ZIP contents: {sorted(allNames)}")
            basenames = {os.path.basename(name) for name in allNames if not name.endswith('/')}

            # Top-level files
            self.assertIn(os.path.basename(self.testFilePath), basenames,
                f"Expected testFilePath basename in ZIP, got: {sorted(basenames)}")
            self.assertIn(os.path.basename(self.testFile2), basenames,
                f"Expected testFile2 basename in ZIP, got: {sorted(basenames)}")

            # Files from inside the folder
            self.assertIn("nested_a.txt", basenames,
                f"Expected 'nested_a.txt' from subdir in ZIP, got: {sorted(basenames)}")
            self.assertIn("nested_b.bin", basenames,
                f"Expected 'nested_b.bin' from subdir in ZIP, got: {sorted(basenames)}")


if __name__ == '__main__':
    unittest.main()
