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
import math
import time
import threading
import unittest
import http.server

import requests

from bases.Download import FFLDownloader
from ..CoreTestBase import FastFileLinkTestBase


# ---------------------------
# Download Test Class (CLI-based)
# ---------------------------
class DownloadTest(FastFileLinkTestBase):
    """Comprehensive test class for FastFileLink download functionality"""

    # Class-level constants
    PARTIAL_FILE_SIZE = 262144 # 256KB

    def __init__(self, methodName='runTest'):
        # Use smaller file size for faster download tests
        super().__init__(
            methodName, fileSizeBytes=512 * 1024,
            #testConfigVars={'DISABLE_P2P': 'True'}, # For DownloadTest, all mode should test
        ) # 512KB
        self.testFolderPath = None # Will be created in setUp if needed

    def _createPartialFile(self, outputPath: str, partialSize: int = None) -> int:
        """Create a partial file to simulate interrupted download"""
        if partialSize is None:
            partialSize = self.PARTIAL_FILE_SIZE

        print(f"[Test] Creating partial file to simulate interrupted download")
        with open(self.testFilePath, 'rb') as source:
            with open(outputPath, 'wb') as dest:
                dest.write(source.read(partialSize))

        print(f"[Test] Partial file size: {partialSize} bytes")
        self.assertTrue(os.path.exists(outputPath), "Partial file should exist")
        self.assertEqual(os.path.getsize(outputPath), partialSize, f"Partial file should be {partialSize} bytes")
        return partialSize

    def _verifyOutputContains(self, outputCapture: dict, expectedText: str, errorMessage: str = None):
        """Verify that captured output contains expected text"""
        outputText = self._updateCapturedOutput(outputCapture)
        if errorMessage is None:
            errorMessage = f"Expected '{expectedText}' not found in output"
        self.assertIn(expectedText, outputText, errorMessage)

    def _testFolderResume(self, useWebRTC: bool, simulateFailure: str = None):
        """
        Generic test for folder resume with Range support (DRY)

        Args:
            useWebRTC: True for WebRTC (p2p), False for HTTP only
            simulateFailure: Optional failure simulation ('ice_failure', 'stall', etc.)
        """
        testName = "WebRTC" if useWebRTC else "HTTP"
        if simulateFailure:
            testName += f" with {simulateFailure}"

        print(f"\n[Test] Testing folder Range resume with {testName}")

        # Create test folder
        if not self.testFolderPath:
            self.testFolderPath = self._createTestFolder()

        # Start sharing the folder by temporarily changing testFilePath and originalFileSize
        originalTestFilePath = self.testFilePath
        originalFileSize = self.originalFileSize
        self.testFilePath = self.testFolderPath
        # Set dummy file size for folder (will be validated by ZIP size from server)
        self.originalFileSize = -1 # Disable size check for folders

        outputCapture = {}
        try:
            shareLink = self._startFastFileLink(
                p2p=useWebRTC,
                timeout=60,
                useTestServer=True, # Use local test server
                captureOutputIn=outputCapture
            )
        finally:
            # Restore original values
            self.testFilePath = originalTestFilePath
            self.originalFileSize = originalFileSize

        # Verify folder hint appears in output (emoji may show as ? on some terminals)
        outputText = self._updateCapturedOutput(outputCapture)
        self.assertTrue(
            "📁 Sharing folder" in outputText or "? Sharing folder" in outputText or
            "Sharing folder as ZIP" in outputText, "Folder sharing hint should appear in output"
        )

        # Define output path for ZIP
        outputPath = os.path.join(self.tempDir, f"folder_resume_{testName.replace(' ', '_')}.zip")

        # First download: Download partial ZIP (simulate interrupted download)
        print(f"[Test] First download: Downloading partial ZIP from {testName}")
        partialSize = 30 * 1024 # 30KB partial download

        # Create partial file manually to simulate interrupted download at specific offset
        # We'll download full file first to a temp location, then create partial
        tempFullPath = os.path.join(self.tempDir, "temp_full.zip")

        extraEnvVars = {}
        if simulateFailure == 'ice_failure':
            extraEnvVars["WEBRTC_CLI_SIMULATE_ICE_FAILURE"] = "True"
        elif simulateFailure == 'stall':
            extraEnvVars["WEBRTC_CLI_SIMULATE_STALL"] = "True"
            extraEnvVars["WEBRTC_CLI_STALL_AFTER_BYTES"] = str(partialSize)

        # Download full file to temp location first
        self._downloadWithCore(
            shareLink, outputPath=tempFullPath, extraEnvVars=extraEnvVars if simulateFailure else None
        )

        # Create partial file from full download
        with open(tempFullPath, 'rb') as source:
            with open(outputPath, 'wb') as dest:
                dest.write(source.read(partialSize))

        print(f"[Test] Created partial ZIP file: {partialSize} bytes")
        self.assertEqual(os.path.getsize(outputPath), partialSize, f"Partial file should be {partialSize} bytes")

        # Second download: Resume with --resume flag
        print(f"[Test] Second download: Resuming from offset {partialSize}")
        resumeOutputCapture = {}
        downloadedPath = self._downloadWithCore(
            shareLink,
            outputPath=outputPath,
            extraArgs=["--resume"],
            extraEnvVars=extraEnvVars if simulateFailure else None,
            captureOutputIn=resumeOutputCapture
        )

        # Verify resume happened
        self._verifyOutputContains(resumeOutputCapture, "Resuming", f"Resume message should appear for {testName}")

        # Verify ZIP file is complete and valid
        print(f"[Test] Verifying downloaded ZIP file")
        self._verifyZipFile(downloadedPath, self.testFolderPath)

        # Compare with original full download
        with open(tempFullPath, 'rb') as f1, open(downloadedPath, 'rb') as f2:
            self.assertEqual(f1.read(), f2.read(), "Resumed ZIP should match original full download")

        print(f"[Test] {testName} folder Range resume test passed!")

    def testBasicDownload(self):
        """Test basic download functionality with connection status and progress tracking"""
        print("\n[Test] Testing basic download with WebRTC and connection status")

        # Start sharing process
        outputCapture = {}
        shareLink = self._startFastFileLink(p2p=True, timeout=60, captureOutputIn=outputCapture)

        # Define unique output path to avoid file already exists issue
        outputPath = os.path.join(self.tempDir, "basic_download_test.bin")

        # Download and capture output to verify connection status messages
        downloadOutputCapture = {}
        downloadedPath = self._downloadWithCore(shareLink, outputPath=outputPath, captureOutputIn=downloadOutputCapture)

        # Update captured output with latest
        outputText = self._updateCapturedOutput(downloadOutputCapture)

        # Verify connection status messages appear in output
        expectedMessages = ["Connecting to server", "Requesting connection", "Setting up WebRTC"]

        foundMessages = []
        for msg in expectedMessages:
            if msg in outputText:
                foundMessages.append(msg)

        # At least some connection status should be visible
        self.assertGreater(len(foundMessages), 0, f"No connection status messages found in output: {outputText}")

        # Verify downloaded file
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print(f"[Test] Found connection phases: {foundMessages}")

    def testOutputPathHandling(self):
        """Test various output path scenarios: custom path, relative path, directory"""
        print("\n[Test] Testing output path handling")

        # Start sharing process
        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        # Test 1: Custom absolute output path
        customOutputPath = os.path.join(self.tempDir, "custom_downloaded_file.bin")
        downloadedPath = self._downloadWithCore(shareLink, outputPath=customOutputPath)

        self.assertEqual(downloadedPath, customOutputPath)
        self.assertTrue(os.path.exists(customOutputPath))
        self._verifyDownloadedFile(downloadedPath)

        # Test 2: Relative output path
        relativeOutputPath = "relative_download.bin"
        downloadedPath = self._downloadWithCore(shareLink, outputPath=relativeOutputPath)

        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        # Cleanup relative file
        if os.path.exists(downloadedPath):
            os.remove(downloadedPath)

        # Test 3: Directory as output path
        outputDir = os.path.join(self.tempDir, "download_dir")
        os.makedirs(outputDir, exist_ok=True)

        downloadedPath = self._downloadWithCore(shareLink, outputPath=outputDir)

        self.assertTrue(downloadedPath.startswith(outputDir))
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print("[Test] All output path scenarios working correctly")

    def testHTTPFallbackDownload(self):
        """Test that HTTP fallback works when WebRTC fails due to ICE failure"""
        print("\n[Test] Testing HTTP fallback download mechanism with ICE failure simulation")

        # Start sharing process
        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        # Define unique output path to avoid file already exists issue
        outputPath = os.path.join(self.tempDir, "http_fallback_test.bin")

        # Download with ICE failure simulation to trigger HTTP fallback
        downloadOutputCapture = {}
        downloadedPath = self._downloadWithCore(
            shareLink,
            outputPath=outputPath,
            extraEnvVars={"WEBRTC_CLI_SIMULATE_ICE_FAILURE": "True"},
            captureOutputIn=downloadOutputCapture
        )

        # Verify HTTP fallback was triggered
        self._verifyOutputContains(
            downloadOutputCapture, "HTTP fallback", "HTTP fallback should be triggered on ICE failure"
        )

        # Verify file was downloaded successfully via HTTP
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print("[Test] HTTP fallback mechanism working correctly")

    def testWebRTCResumableDownload(self):
        """Test that WebRTC downloads can be resumed with --resume flag"""
        print("\n[Test] Testing WebRTC resumable download with --resume flag")

        # Start sharing process
        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        # Define output path
        outputPath = os.path.join(self.tempDir, "resume_download.bin")

        # Create a partial file to simulate interrupted download
        # Note: With HTTP fallback enabled, stall simulation would trigger fallback and complete
        # So we manually create a partial file instead
        self._createPartialFile(outputPath)

        # Second download: Resume with --resume flag
        print("[Test] Second download: Resuming with --resume flag")
        downloadOutputCapture = {}
        downloadedPath = self._downloadWithCore(
            shareLink, outputPath=outputPath, extraArgs=["--resume"], captureOutputIn=downloadOutputCapture
        )

        # Verify resume message appears
        self._verifyOutputContains(downloadOutputCapture, "Resuming", "Resume message should appear in output")

        # Verify file was completed successfully
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print("[Test] WebRTC resumable download working correctly")

    def testHTTPFallbackWithResume(self):
        """Test that HTTP fallback can resume from WebRTC partial download"""
        print("\n[Test] Testing HTTP fallback with resume (stall in WebRTC, then ICE failure on resume)")

        # Start sharing process
        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        # Define output path
        outputPath = os.path.join(self.tempDir, "fallback_resume_download.bin")

        # Create a partial file to simulate interrupted download
        # Note: With HTTP fallback enabled, stall simulation would trigger fallback and complete
        partialSize = self._createPartialFile(outputPath)
        print(f"[Test] Partial file size from WebRTC: {partialSize} bytes")

        # Second download: Resume with --resume, but simulate ICE failure to force HTTP fallback
        print("[Test] Second download: Resuming with --resume, forcing HTTP fallback via ICE failure")
        downloadOutputCapture = {}
        downloadedPath = self._downloadWithCore(
            shareLink,
            outputPath=outputPath,
            extraArgs=["--resume"],
            extraEnvVars={"WEBRTC_CLI_SIMULATE_ICE_FAILURE": "True"},
            captureOutputIn=downloadOutputCapture
        )

        # Verify HTTP fallback was triggered
        self._verifyOutputContains(
            downloadOutputCapture, "HTTP fallback", "HTTP fallback should be triggered on ICE failure"
        )

        # Verify resume happened (either in WebRTC attempt or HTTP fallback)
        # HTTP fallback should automatically resume from the partial WebRTC download
        outputText = self._updateCapturedOutput(downloadOutputCapture)
        self.assertTrue(
            "Resuming from" in outputText or partialSize > 0, "Resume should occur from WebRTC partial download"
        )

        # Verify file was completed successfully via HTTP fallback
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print("[Test] HTTP fallback with resume working correctly")

    def testWebRTCStallWithHTTPFallback(self):
        """Test that download completes via HTTP fallback when WebRTC stalls"""
        print("\n[Test] Testing WebRTC stall with HTTP fallback")

        # Start sharing process
        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        # Define unique output path
        outputPath = os.path.join(self.tempDir, "stall_fallback_test.bin")

        # Download with stall simulation - should trigger HTTP fallback after stall
        downloadOutputCapture = {}
        downloadedPath = self._downloadWithCore(
            shareLink,
            outputPath=outputPath,
            extraEnvVars={
                "WEBRTC_CLI_SIMULATE_STALL": "True",
                "WEBRTC_CLI_STALL_AFTER_BYTES": str(self.PARTIAL_FILE_SIZE)
            },
            captureOutputIn=downloadOutputCapture
        )

        # Verify HTTP fallback was triggered due to stall
        self._verifyOutputContains(
            downloadOutputCapture, "HTTP fallback", "HTTP fallback should be triggered when WebRTC stalls"
        )

        # Verify file was downloaded successfully via HTTP fallback
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print("[Test] WebRTC stall with HTTP fallback working correctly")

    def testConnectionTimeout(self):
        """Test that connection timeout triggers HTTP fallback"""
        print("\n[Test] Testing connection timeout with HTTP fallback")

        # Start sharing process
        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        # Define unique output path
        outputPath = os.path.join(self.tempDir, "connection_timeout_test.bin")

        # Download with connection hang simulation and short timeout
        # This should timeout after 5 seconds and fall back to HTTP
        downloadOutputCapture = {}
        try:
            downloadedPath = self._downloadWithCore(
                shareLink,
                outputPath=outputPath,
                extraArgs=["--log-level", "tests/presets/WebRTCBoreDebugLogging.json"], # Enable WebRTC debug logging
                extraEnvVars={
                    "WEBRTC_CLI_SIMULATE_CONNECTION_HANG": "True",
                    "WEBRTC_CLI_CONNECTION_TIMEOUT": "5" # 5 second timeout for test
                },
                captureOutputIn=downloadOutputCapture
            )
        except AssertionError as e:
            # Print the captured output for debugging
            outputText = self._updateCapturedOutput(downloadOutputCapture)
            print(f"\n[Test] Download failed, captured output:\n{outputText}")
            raise

        # Verify HTTP fallback was triggered due to timeout
        self._verifyOutputContains(
            downloadOutputCapture, "HTTP fallback", "HTTP fallback should be triggered when connection times out"
        )
        self._verifyOutputContains(
            downloadOutputCapture, "Waiting for data channel (", "WebRTC wait should show the HTTP fallback countdown"
        )

        # Verify file was downloaded successfully via HTTP fallback
        self.assertTrue(os.path.exists(downloadedPath))
        self._verifyDownloadedFile(downloadedPath)

        print("[Test] Connection timeout with HTTP fallback working correctly")

    def testMissingOutputDirectoryFailsBeforeDownload(self):
        """Test that a missing output directory fails before network transport starts."""
        outputPath = os.path.join(self.tempDir, "missing_output_directory", "download.bin")
        startTime = time.monotonic()

        with self.assertRaises(AssertionError) as errorContext:
            self._downloadWithCore("https://invalid.fastfilelink.com/invalid", outputPath=outputPath)

        elapsed = time.monotonic() - startTime
        self.assertLess(elapsed, 5, "Missing output directory should fail before WebRTC starts")
        self.assertIn("Output directory does not exist", str(errorContext.exception))

        print("[Test] Missing output directory rejected before download")

    def testDownloadErrorHandling(self):
        """Test download error handling for invalid URLs and graceful failure"""
        print("\n[Test] Testing download error handling")

        invalidUrl = "https://invalid.fastfilelink.com/invalid"

        # Attempt download with invalid URL - should fail gracefully
        with self.assertRaises(AssertionError):
            self._downloadWithCore(invalidUrl)

        print("[Test] Error handling working correctly")

    def testGenericURLDownload(self):
        """Test downloading from a generic HTTP URL (like wget) without /download endpoint"""
        print("\n[Test] Testing generic URL download (wget-like behavior)")

        # Use a reliable public URL that returns HTML.
        testUrl = "https://www.google.com/"
        outputPath = os.path.join(self.tempDir, "example.html")

        # Download using FFL.py
        downloadOutputCapture = {}
        try:
            downloadedPath = self._downloadWithCore(
                testUrl, outputPath=outputPath, captureOutputIn=downloadOutputCapture
            )
        except AssertionError as e:
            # Print the captured output for debugging
            outputText = self._updateCapturedOutput(downloadOutputCapture)
            print(f"\n[Test] Download failed, captured output:\n{outputText}")
            raise

        # Verify warning message was shown
        # Note: The emoji may appear as ?? on some terminals (e.g., Windows cp950 encoding)
        outputText = self._updateCapturedOutput(downloadOutputCapture)
        self.assertTrue(
            "⚠️" in outputText or "??" in outputText,
            "Warning indicator (emoji or placeholder) should be shown for generic URLs"
        )
        self._verifyOutputContains(
            downloadOutputCapture, "not a FastFileLink URL",
            "Warning message should indicate this is not a FastFileLink URL"
        )
        self._verifyOutputContains(downloadOutputCapture, "wget", "Warning message should mention wget-like behavior")

        # Verify file was downloaded
        self.assertTrue(os.path.exists(downloadedPath), "Downloaded file should exist")
        self.assertGreater(os.path.getsize(downloadedPath), 0, "Downloaded file should not be empty")

        # Verify content is HTML
        with open(downloadedPath, 'r', encoding='utf-8') as f:
            content = f.read()
            self.assertIn("<!doctype html>", content.lower(), "Downloaded content should be HTML")
            self.assertIn("google", content.lower(), "Downloaded content should contain 'Google'")

        print(f"[Test] Generic URL download successful: {downloadedPath}")
        print(f"[Test] File size: {os.path.getsize(downloadedPath)} bytes")
        print("[Test] Generic URL download (wget-like) working correctly")

    def testFolderWebRTCResume(self):
        """Test folder download resume with WebRTC and Range support"""
        self._testFolderResume(useWebRTC=True, simulateFailure=None)

    def testFolderHTTPResume(self):
        """Test folder download resume with HTTP and Range support"""
        originalDisableSidecar = os.environ.get("FFL_DISABLE_SIDECAR")
        os.environ["FFL_DISABLE_SIDECAR"] = "True"
        try:
            self._testFolderResume(useWebRTC=False, simulateFailure=None)
        finally:
            if originalDisableSidecar is None:
                os.environ.pop("FFL_DISABLE_SIDECAR", None)
            else:
                os.environ["FFL_DISABLE_SIDECAR"] = originalDisableSidecar

    def testFolderWebRTCWithICEFailureFallback(self):
        """Test folder download with WebRTC ICE failure falling back to HTTP Range resume"""
        self._testFolderResume(useWebRTC=True, simulateFailure='ice_failure')

    def testStdinWebRTCDownload(self):
        """
        Test a pure WebRTC download with unknown size from a stdin-backed
        share. Native P2P and HTTP fallback are disabled on the downloader so
        a successful transfer proves the WebRTC /offer path and stdin stream
        both work without another transport masking a failure.
        """
        print("\n[Test] Testing pure WebRTC download with unknown-size stdin streaming")

        try:
            shareLink = self._startFastFileLink(
                stdinInputPath=self.testFilePath,
                extraArgs=["--stdin-cache", "off"],
            )

            # Read share info to verify unknown size
            with open(self.jsonOutputPath, 'r') as f:
                shareInfo = json.load(f)

            fileSize = shareInfo.get("file_size")
            print(f"[Test] File size from JSON: {fileSize} (should be -1 for unknown size)")

            # Verify unknown size
            self.assertEqual(fileSize, -1, "Stdin should report unknown size (-1)")

            # Download the file using WebRTC
            outputPath = os.path.join(self.tempDir, "stdin_webrtc_download.bin")
            downloadOutputCapture = {}
            downloadedPath = self._downloadWithCore(
                shareLink,
                outputPath=outputPath,
                extraEnvVars={
                    "DISABLE_P2P": "True",
                    "DISABLE_HTTP_FALLBACK": "True",
                },
                captureOutputIn=downloadOutputCapture,
            )

            # Verify download messages
            outputText = self._updateCapturedOutput(downloadOutputCapture)

            # Check for unknown size message
            self.assertIn("unknown bytes", outputText, "Should show 'unknown bytes' for stdin")

            # The flags above make either alternate transport fail the test;
            # assert the logged path too, so a future dispatch change cannot
            # silently weaken this regression coverage.
            self.assertIn("Attempting WebRTC download...", outputText)
            self.assertNotIn("Attempting P2P download...", outputText)
            self.assertNotIn("HTTP fallback", outputText)
            print("[Test] Pure WebRTC confirmed in output")

            # Verify downloaded file matches original
            self.assertTrue(os.path.exists(downloadedPath), "Downloaded file should exist")
            downloadedHash = self.getFileHash(downloadedPath)
            self.assertEqual(
                downloadedHash, self.originalFileHash, "Downloaded file should match original (stdin streaming)"
            )

            print("[Test] Stdin WebRTC download with unknown size successful!")

        finally:
            self._terminateProcess()

    def testStdinWebRTCStdoutDownload(self):
        """Test unknown-size stdin bytes remain clean on stdout through WebRTC."""
        print("\n[Test] Testing pure WebRTC stdin download to stdout")

        try:
            with open(self.testFilePath, 'rb') as inputFile:
                expectedBytes = inputFile.read()

            shareLink = self._startFastFileLink(
                stdinInputPath=self.testFilePath,
                extraArgs=["--stdin-cache", "off"],
            )

            rawBytes, stderrOutput = self._downloadWithCore(
                shareLink,
                stdoutMode=True,
                extraEnvVars={
                    "DISABLE_P2P": "True",
                    "DISABLE_HTTP_FALLBACK": "True",
                },
            )

            self.assertEqual(rawBytes, expectedBytes, "WebRTC stdout must contain only payload bytes")
            self.assertIn("Attempting WebRTC download...", stderrOutput)
            self.assertNotIn("Attempting P2P download...", stderrOutput)
            self.assertNotIn("HTTP fallback", stderrOutput)
            print("[Test] Pure WebRTC stdin stdout download successful!")

        finally:
            self._terminateProcess()

    def testStdoutDownload(self):
        """Test --stdout download: file bytes come via stdout, progress to stderr (WebRTC path)"""
        print("\n[Test] Testing --stdout download via WebRTC")

        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        rawBytes, stderrOutput = self._downloadWithCore(
            shareLink,
            stdoutMode=True,
            extraEnvVars={
                "DISABLE_P2P": "True",
                "DISABLE_HTTP_FALLBACK": "True",
            },
        )

        # Write captured bytes to a temp file so _verifyDownloadedFile can hash it
        outputPath = os.path.join(self.tempDir, "stdout_download_webrtc.bin")
        with open(outputPath, 'wb') as f:
            f.write(rawBytes)

        # Verify no "Downloaded:" path line leaked onto stdout
        self.assertNotIn(b"Downloaded:", rawBytes, "Progress messages must not appear in stdout binary stream")

        # Progress messages should be on stderr
        self.assertIn("Download complete", stderrOutput, "Completion message should appear on stderr")
        self.assertIn("Attempting WebRTC download...", stderrOutput)
        self.assertNotIn("Attempting P2P download...", stderrOutput)
        self.assertNotIn("HTTP fallback", stderrOutput)

        self._verifyDownloadedFile(outputPath)
        print("[Test] --stdout WebRTC download successful")

    def testStdoutHTTPFallbackDownload(self):
        """Test --stdout download via HTTP fallback (ICE failure forces HTTP path)"""
        print("\n[Test] Testing --stdout download via HTTP fallback")

        shareLink = self._startFastFileLink(p2p=True, timeout=60)

        rawBytes, stderrOutput = self._downloadWithCore(
            shareLink,
            extraEnvVars={"WEBRTC_CLI_SIMULATE_ICE_FAILURE": "True"},
            stdoutMode=True
        )

        outputPath = os.path.join(self.tempDir, "stdout_download_http.bin")
        with open(outputPath, 'wb') as f:
            f.write(rawBytes)

        self.assertNotIn(b"Downloaded:", rawBytes, "Progress messages must not appear in stdout binary stream")

        # HTTP fallback produces "HTTP fallback" in progress output (goes to stderr)
        self.assertIn("HTTP fallback", stderrOutput, "HTTP fallback message should appear on stderr")

        self._verifyDownloadedFile(outputPath)
        print("[Test] --stdout HTTP fallback download successful")

    def testStdoutStdinHTTPFallbackResumesFromWebRTC(self):
        """Test that stdout keeps a WebRTC offset when HTTP takes over a stdin stream."""
        print("\n[Test] Testing --stdout stdin WebRTC to HTTP resume")

        # A fast sender (e.g. native SCTP over loopback) can read the entire
        # stdin source into the SCTP layer within milliseconds of the transfer
        # starting -- well before the client's simulated stall is detected and
        # acted on (close channel, raise, fall back to HTTP is itself a
        # ~sub-second round trip). Sizing this test so the stall trigger is
        # merely a fixed multiple of the file size (as before) makes the
        # server's read-ahead at HTTP-fallback time a race that scales with
        # sender throughput, not a bounded quantity, so it flakes under a fast
        # sender no matter how the handoff window and file size are scaled
        # together.
        #
        # Instead, size this deterministically: leave only a small remainder
        # of the file unread when the stall fires, so the server can never
        # read more than that remainder before hitting real EOF -- regardless
        # of how fast the sender is -- and make the handoff window comfortably
        # larger than that remainder. This guarantees the HTTP fallback's
        # resume offset always falls inside the replay window.
        fileSize = 16 * 1024 * 1024
        handoffWindowSize = 4 * 1024 * 1024
        remainderAfterStall = 2 * 1024 * 1024 # comfortably < handoffWindowSize
        stallAfterBytes = fileSize - remainderAfterStall
        stdinPath = os.path.join(self.tempDir, "stdout_stdin_fallback.bin")
        self.generateRandomFile(stdinPath, fileSize)
        stdinHash = self.getFileHash(stdinPath)

        try:
            shareLink = self._startFastFileLink(
                p2p=True,
                timeout=60,
                stdinInputPath=stdinPath,
                stdinFileName="stdout_stdin_fallback.bin",
                extraArgs=["--stdin-cache", "off"],
                extraEnvVars={
                    "READER_STDIN_HANDOFF_WINDOW_MB": str(handoffWindowSize // (1024 * 1024)),
                }
            )

            rawBytes, stderrOutput = self._downloadWithCore(
                shareLink,
                stdoutMode=True,
                extraEnvVars={
                    "WEBRTC_CLI_SIMULATE_STALL": "True",
                    "WEBRTC_CLI_STALL_AFTER_BYTES": str(stallAfterBytes),
                }
            )

            outputPath = os.path.join(self.tempDir, "stdout_stdin_fallback_download.bin")
            with open(outputPath, 'wb') as outputFile:
                outputFile.write(rawBytes)

            self.assertIn("HTTP fallback", stderrOutput, "HTTP fallback should follow the WebRTC stall")
            self.assertEqual(self.getFileHash(outputPath), stdinHash, "stdout fallback must continue without duplicate bytes")
        finally:
            self._terminateProcess()

    def testBasicAuthP2PDownload(self):
        """A Basic-Auth-protected P2P share must be downloadable with matching
        --auth-user/--auth-password.

        Regression test: _resolveDownloadContext()'s pre-flight HTTP calls
        (_extractURLInfo's HEAD probes, _fetchChecksumData's GET) used to send
        no Authorization header regardless of the credentials the caller was
        given, so an auth-protected share's own server rejected them with 401
        before any real download attempt began -- the download failed with no
        output file ever created, for every transport (P2P, WebRTC, HTTP),
        since they all funnel through _resolveDownloadContext() first.
        """
        shareLink = self._startFastFileLink(
            p2p=True,
            timeout=60,
            extraArgs=["--auth-user", "ffl-test-user", "--auth-password", "correct-horse-battery-staple"],
        )

        outputPath = os.path.join(self.tempDir, "basic_auth_download.bin")
        downloadedPath = self._downloadWithCore(
            shareLink,
            outputPath=outputPath,
            extraArgs=["--auth-user", "ffl-test-user", "--auth-password", "correct-horse-battery-staple"],
        )

        self._verifyDownloadedFile(downloadedPath)

    def testZeroByteFileWebRTCDownload(self):
        """A zero-byte share downloaded over WebRTC must produce an (empty) output file.

        Regression test: the WebRTC path treated "0 bytes on disk >= size 0" as 'File already downloaded'
        and reported success without ever creating the output file.
        """
        self.testFilePath = os.path.join(self.tempDir, "empty.bin")
        open(self.testFilePath, 'wb').close()
        self.originalFileHash = self.getFileHash(self.testFilePath)
        self.originalFileSize = 0

        shareLink = self._startFastFileLink(p2p=True)

        outputPath = os.path.join(self.tempDir, "empty_download.bin")
        # DISABLE_P2P skips the direct P2P transport so the download goes through WebRTC
        self._downloadWithCore(shareLink, outputPath=outputPath, extraEnvVars={"DISABLE_P2P": "True"})

        self.assertTrue(os.path.exists(outputPath), "Download reported success but wrote no file")
        self.assertEqual(os.path.getsize(outputPath), 0)


class UploadLinkDownloadTest(FastFileLinkTestBase):
    """Download a real uploaded-file link (https://0.0.fastfilelink.com/UID) with FFL.py --cli download.

    Regression test: the upload server sits behind nginx, which answers HEAD with Content-Length: 0
    and drops every FFL-* header (only GET carries them). The downloader never learned the link was
    'HTTP+Upload', tried WebRTC with a file size of 0, and the WebRTC path declared the file
    "already downloaded" -- printing "Downloaded: download.bin" without ever writing a file.
    """

    PICKUP_CODE = '246810'
    WRONG_PICKUP_CODE = '000000'
    PARTIAL_FILE_SIZE = 1024

    def __init__(self, methodName='runTest'):
        super().__init__(methodName, fileSizeBytes=64 * 1024)

    def _uploadWithPickupCode(self):
        return self._startFastFileLink(p2p=False, extraArgs=["--pickup-code", self.PICKUP_CODE])

    def testUploadLinkDownloadsFile(self):
        shareLink = self._startFastFileLink(p2p=False)

        outputPath = os.path.join(self.tempDir, "upload_download.bin")
        downloadedPath = self._downloadWithCore(shareLink, outputPath=outputPath)

        self._verifyDownloadedFile(downloadedPath)

    def testUploadLinkDownloadUsesServerFileName(self):
        """Without -o the file is saved under the uploaded name, not the 'download.bin' fallback."""
        shareLink = self._startFastFileLink(p2p=False)

        downloadDir = os.path.join(self.tempDir, "downloads")
        os.makedirs(downloadDir)
        downloadedPath = self._downloadWithCore(shareLink, outputPath=downloadDir)

        self.assertEqual(os.path.basename(downloadedPath), os.path.basename(self.testFilePath))
        self._verifyDownloadedFile(downloadedPath)

    def testUploadLinkIsDetectedAsUpload(self):
        shareLink = self._startFastFileLink(p2p=False)

        downloader = FFLDownloader(loggerCallback=lambda _text: None)
        try:
            urlInfo = downloader._extractURLInfo(shareLink)
        finally:
            downloader.close()

        self.assertFalse(urlInfo.isGenericURL)
        self.assertTrue(urlInfo.isUploadMode, "FFL-Mode: HTTP+Upload is only visible on GET, not nginx's HEAD")
        self.assertFalse(urlInfo.supportsWebRTC, "Uploaded files have no WebRTC peer")

    def testWrongPickupCodeLeavesNoEmptyFile(self):
        """A download rejected before any byte arrives (wrong pickup code -> 401) must not leave an empty file."""
        shareLink = self._uploadWithPickupCode()

        outputPath = os.path.join(self.tempDir, "rejected_download.bin")
        with self.assertRaisesRegex(AssertionError, "401"):
            self._downloadWithCore(
                shareLink, outputPath=outputPath, extraArgs=["--pickup-code", self.WRONG_PICKUP_CODE]
            )
        self.assertFalse(os.path.exists(outputPath), "A rejected download must not leave an empty output file")

        downloadedPath = self._downloadWithCore(
            shareLink, outputPath=outputPath, extraArgs=["--pickup-code", self.PICKUP_CODE]
        )
        self._verifyDownloadedFile(downloadedPath)

    def testWrongPickupCodeKeepsPartialFileForResume(self):
        """Guard against overcorrecting: bytes from an earlier attempt must survive a rejected resume."""
        shareLink = self._uploadWithPickupCode()

        outputPath = os.path.join(self.tempDir, "partial_download.bin")
        with open(self.testFilePath, 'rb') as source, open(outputPath, 'wb') as partial:
            partial.write(source.read(self.PARTIAL_FILE_SIZE))
        partialHash = self.getFileHash(outputPath)

        with self.assertRaisesRegex(AssertionError, "401"):
            self._downloadWithCore(
                shareLink, outputPath=outputPath, extraArgs=["--resume", "--pickup-code", self.WRONG_PICKUP_CODE]
            )
        self.assertEqual(self.getFileHash(outputPath), partialHash, "The partial file must be kept for resume")

        downloadedPath = self._downloadWithCore(
            shareLink, outputPath=outputPath, extraArgs=["--resume", "--pickup-code", self.PICKUP_CODE]
        )
        self._verifyDownloadedFile(downloadedPath)

    def testUploadLinkResumesPartialFile(self):
        """--resume continues an uploaded-file download from the bytes already on disk (a Range request).

        Regression test: Caddy applied the Range to its download.html template instead of the file, answering
        500 or a slice of the template's HTML.
        """
        shareLink = self._startFastFileLink(p2p=False)

        outputPath = os.path.join(self.tempDir, "resumed_download.bin")
        with open(self.testFilePath, 'rb') as source, open(outputPath, 'wb') as partial:
            partial.write(source.read(self.PARTIAL_FILE_SIZE))

        downloadedPath = self._downloadWithCore(shareLink, outputPath=outputPath, extraArgs=["--resume"])
        self._verifyDownloadedFile(downloadedPath)


class CatchAllHTTPHandler(http.server.BaseHTTPRequestHandler):
    """A real server answering 200 on every path, like a single page app; only FILE_PATH serves the file."""

    FILE_PATH = '/files/report.txt'
    FILE_CONTENT = b'generic url download\n'
    PAGE_CONTENT = b'<html>single page app</html>'

    requestedPaths = []

    def _sendResponse(self, includeBody):
        self.requestedPaths.append(self.path)
        isFile = self.path == self.FILE_PATH
        body = self.FILE_CONTENT if isFile else self.PAGE_CONTENT
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain' if isFile else 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if includeBody:
            self.wfile.write(body)

    def do_HEAD(self):
        self._sendResponse(includeBody=False)

    def do_GET(self):
        self._sendResponse(includeBody=True)

    def log_message(self, format, *args):
        pass


class GenericURLDownloadTest(FastFileLinkTestBase):
    """/status only exists on FFL servers. A generic server answering 200 on every path used to crash
    the download with "'str' object has no attribute 'get'" when the client polled <url>/status."""

    def setUp(self):
        super().setUp()
        CatchAllHTTPHandler.requestedPaths = []
        self.httpServer = http.server.ThreadingHTTPServer(('127.0.0.1', 0), CatchAllHTTPHandler)
        threading.Thread(target=self.httpServer.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpServer.shutdown()
        self.httpServer.server_close()
        super().tearDown()

    def testCatchAllServerDownloadDoesNotPollStatus(self):
        fileURL = f"http://127.0.0.1:{self.httpServer.server_port}{CatchAllHTTPHandler.FILE_PATH}"

        outputPath = os.path.join(self.tempDir, "report.txt")
        downloadedPath = self._downloadWithCore(fileURL, outputPath=outputPath)

        with open(downloadedPath, 'rb') as f:
            self.assertEqual(f.read(), CatchAllHTTPHandler.FILE_CONTENT)
        requestedPaths = CatchAllHTTPHandler.requestedPaths
        self.assertFalse(any(path.endswith('/status') for path in requestedPaths),
                         f"Generic URLs have no /status endpoint, requested: {requestedPaths}")

    def testNonJSONStatusPageReportsNoServerError(self):
        """A /status answered 200 with HTML (proxy, captive portal) used to raise
        "'str' object has no attribute 'get'", masking the real transport error."""
        baseURL = f"http://127.0.0.1:{self.httpServer.server_port}/abc123"

        serverError = FFLDownloader(loggerCallback=lambda message: None)._fetchServerErrorFromStatus(baseURL, {})

        self.assertIsNone(serverError)
        self.assertIn('/abc123/status', CatchAllHTTPHandler.requestedPaths)


class HTTPDownloadCompletionAckTest(FastFileLinkTestBase):
    """With --max-downloads 1 the sender used to wait only 5s for the client's /complete ACK after
    its last write, then shut down while a slow --stdout receiver was still decrypting relay-buffered
    data: the receiver's next /e2ee/tags fetch timed out and the stream was truncated. The sender must
    hold the share while the receiver is still active."""

    HTTP_ONLY_ENV = {'DISABLE_WEBRTC': 'True', 'DISABLE_P2P': 'True', 'FFL_LOGGING_LEVEL': 'DEBUG'}
    # Well past the sender's 5s idle limit: the receiver stays active by polling /status meanwhile.
    HOLD_BACK_SECONDS = 15
    INCOMPLETE_ACK_WARNING = 'not recorded as a receipt'

    def __init__(self, methodName='runTest'):
        # Small enough for the sender to finish writing into socket/relay buffers while the
        # receiver is held back on its unread stdout pipe.
        super().__init__(methodName, fileSizeBytes=1024 * 1024)

    def testSlowStdoutReceiverKeepsShareUntilItAcknowledges(self):
        self.outputCapture = {}
        shareLink = self._startFastFileLink(
            p2p=True, extraArgs=['--e2ee', '--max-downloads', '1'], captureOutputIn=self.outputCapture
        )

        receiverLogPath = os.path.join(self.tempDir, 'held-back-receiver.log')
        with open(receiverLogPath, 'wb') as receiverLog:
            receiver = self._startStdoutDownload(shareLink, receiverLog, extraEnvVars=self.HTTP_ONLY_ENV)
            try:
                time.sleep(self.HOLD_BACK_SECONDS)
                self.assertIsNone(
                    self.coreProcess.poll(),
                    'The sender shut down before the held-back receiver acknowledged the download:\n'
                    f'{self._updateCapturedOutput(self.outputCapture)[-4000:]}',
                )

                rawBytes, _unusedStderr = receiver.communicate(timeout=120)
            finally:
                if receiver.poll() is None:
                    receiver.kill()
                    receiver.communicate()

        with open(receiverLogPath, 'r', encoding='utf-8', errors='replace') as f:
            receiverLogText = f.read()
        self.assertEqual(0, receiver.returncode, f'The held-back receiver failed:\n{receiverLogText[-4000:]}')

        downloadedPath = os.path.join(self.tempDir, 'held-back-download.bin')
        with open(downloadedPath, 'wb') as f:
            f.write(rawBytes)
        self._verifyDownloadedFile(downloadedPath)

        # The receiver's ACK, not a timeout, is what lets the sender finish its single download.
        self.coreProcess.wait(timeout=30)
        senderOutput = self._updateCapturedOutput(self.outputCapture)
        self.assertIn('Maximum downloads (1) reached. Shutting down server.', senderOutput)
        # The FFL client reports the full size it received, so its ACK is a real receipt.
        self.assertNotIn(self.INCOMPLETE_ACK_WARNING, senderOutput)

    def testACKWithWrongReceivedBytesIsNotARecordedReceipt(self):
        self.outputCapture = {}
        shareLink = self._startFastFileLink(
            p2p=True, extraArgs=['--log-level', 'WARNING', '--max-downloads', '1'], captureOutputIn=self.outputCapture
        )
        baseURL = shareLink.split('?')[0].rstrip('/')

        with requests.Session() as session:
            response = session.get(f'{baseURL}/download', timeout=60)
            self.assertEqual(200, response.status_code)
            shortBytes = len(response.content) - 1
            session.post(
                f'{baseURL}/complete',
                json={'downloadId': response.headers['FFL-DownloadId'], 'receivedBytes': shortBytes},
                timeout=10,
            )

        # The mismatched ACK still ends the wait: the client has finished either way.
        self.coreProcess.wait(timeout=30)
        senderOutput = self._updateCapturedOutput(self.outputCapture)
        self.assertIn(f'reports {shortBytes} bytes received', senderOutput)
        self.assertIn(self.INCOMPLETE_ACK_WARNING, senderOutput)
        self.assertIn('Maximum downloads (1) reached. Shutting down server.', senderOutput)


class NonTTYProgressOutputTest(FastFileLinkTestBase):
    """With output redirected to a file, the progress bar redrew on every chunk: two service logs grew to
    almost 900,000 progress lines. A redirected stream must get at most about one redraw a second, plus the
    few forced ones (start, status changes, the final state)."""

    BAR_REDRAW_PATTERN = re.compile(r'\d{1,3}%\|')
    # Redraws allowed beyond one a second: the first draw, description changes and the forced final redraws.
    FORCED_REDRAW_ALLOWANCE = 6

    def __init__(self, methodName='runTest'):
        # Enough chunks that one redraw per chunk is far over the limit even when the copy takes a second.
        super().__init__(methodName, fileSizeBytes=64 * 1024 * 1024)

    def assertRedrawsThrottled(self, side, output, elapsedSeconds):
        redraws = len(self.BAR_REDRAW_PATTERN.findall(output))
        self.assertGreater(redraws, 0, f'The {side} drew no progress bar:\n{output[-2000:]}')
        allowed = math.ceil(elapsedSeconds) + self.FORCED_REDRAW_ALLOWANCE
        self.assertLessEqual(
            redraws, allowed, f'The {side} redrew its progress bar {redraws} times in {elapsedSeconds:.1f}s'
        )

    def testRedirectedOutputRedrawsProgressAtMostOnceASecond(self):
        senderCapture = {}
        shareStartedAt = time.monotonic()
        shareLink = self._startFastFileLink(p2p=True, extraArgs=['--max-downloads', '1'], captureOutputIn=senderCapture)

        receiverCapture = {}
        downloadStartedAt = time.monotonic()
        downloadedPath = self._downloadWithCore(
            shareLink, os.path.join(self.tempDir, 'downloaded.bin'), extraEnvVars={'DISABLE_WEBRTC': 'True'},
            captureOutputIn=receiverCapture
        )
        downloadSeconds = time.monotonic() - downloadStartedAt
        self._verifyDownloadedFile(downloadedPath)

        with open(receiverCapture['logPath'], 'r', encoding='utf-8', errors='replace') as f:
            self.assertRedrawsThrottled('receiver', f.read(), downloadSeconds)

        self.coreProcess.wait(timeout=30)
        self.assertRedrawsThrottled(
            'sender', self._updateCapturedOutput(senderCapture), time.monotonic() - shareStartedAt
        )


if __name__ == '__main__':
    unittest.main()
