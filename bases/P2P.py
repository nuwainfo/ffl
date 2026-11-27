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

"""FFL-side direct P2P download glue with TCP/HTTPS and UDP/QUIC paths.

This file is based on the newer P2P.py supplied with the integration request.
It intentionally keeps FFL policy (metadata, output paths, resume, E2EE,
checksum and fallback) in FFL while delegating ICE/QUIC transport mechanics to
ffl-p2p.
"""

import contextlib
import datetime
import hashlib
import logging
import os
import sys
import threading
import time

from dataclasses import dataclass, replace
from enum import IntEnum
from urllib.parse import urlsplit

from bases.Checksum import DEFAULT_CHECKSUM_ALGORITHM
from bases.E2EE import CryptoHelper
from bases.I18n import _
from bases.Kernel import FFLEvent, Throttler, getLogger
from bases.Progress import Progress
from bases.Settings import SettingsGetter, TRANSFER_CHUNK_SIZE, TransferTransport
from bases.Utils import flushPrint, formatSize, getEnv

logger = getLogger(__name__)

try:
    from ffl_p2p import (
        ICEConfiguration, ICEServer, P2PAnswer, P2PConnectivityTimeout,
        P2PConnector, P2PPublisher, QUICFileClient, QUICFileServer, TCPPublisher,
    )
except ImportError:
    ICEConfiguration = ICEServer = P2PAnswer = P2PConnectivityTimeout = None
    P2PConnector = P2PPublisher = QUICFileClient = QUICFileServer = TCPPublisher = None


def isP2PAvailable():
    return P2PConnector is not None and not getEnv('DISABLE_P2P', False)


class P2PTransferIdentity:
    """Names one direct QUIC transfer on the HTTPS control plane (progress,
    events and the /complete ACK).

    Every publisher pins its own QUIC certificate and serves at most one QUIC
    download, so both peers derive the same id from that certificate without
    any extra signaling, and concurrent recipients of one share never collide.
    """

    @staticmethod
    def fromQUICCertificate(certificate):
        return hashlib.sha256(certificate.encode('utf-8')).hexdigest()


class P2PConfiguration:
    """Build ffl-p2p's STUN-only configuration from shared ICE settings."""

    # RFC 5737 TEST-NET-1 is never assigned to a local interface.
    UNUSABLE_BIND_ADDRESS = '192.0.2.1'

    @classmethod
    def createICEConfiguration(cls):
        if not isP2PAvailable():
            return None

        cls._enableNativeDebugLogging()

        stunURLs = SettingsGetter.getInstance().getSTUNServerURLs()
        return ICEConfiguration(
            iceServers=[ICEServer(urls=url) for url in stunURLs],
            bindAddress=cls._resolveBindAddress(),
        )

    @classmethod
    def _resolveBindAddress(cls):
        """Test hook: P2P_SIMULATE_UDP_SETUP_FAILURE binds ICE to an address the
        host does not own, so ffl-p2p really fails to open its UDP socket and
        direct UDP is unavailable while direct TCP still works."""
        if getEnv('P2P_SIMULATE_UDP_SETUP_FAILURE', False):
            return cls.UNUSABLE_BIND_ADDRESS

        return None

    @staticmethod
    def _enableNativeDebugLogging():
        if logging.getLogger().isEnabledFor(logging.DEBUG):
            os.environ.setdefault('FFL_P2P_NATIVE_LOGGING_LEVEL', 'DEBUG')


class QUICFileSender:
    """Map FFL reader, E2EE, checksum, and progress state onto a QUIC stream."""

    @dataclass
    class _TransferState:
        downloadId: str
        startedAt: float | None = None # set once the downloader requests the file
        progress: Progress | None = None

        @property
        def started(self):
            return self.startedAt is not None

    def __init__(self, session, server=None, timeout=600):
        self.session = session
        self.server = server
        self.timeout = timeout

    def _fileInfo(self):
        reader = self.session.reader
        return reader.contentName, reader.size, reader

    def _createProgress(self, size, offset):
        settingsGetter = SettingsGetter.getInstance()
        
        progress = Progress(
            size,
            sizeFormatter=formatSize,
            loggerCallback=flushPrint,
            useBar=settingsGetter.isCLIMode(),
            description=_('P2P QUIC'),
        )
    
        if offset > 0:
            progress.update(offset)
            
        return progress

    def _iterWireChunks(self, offset, transferState):
        name, size, reader = self._fileInfo()
        if offset < 0 or (size is not None and offset > size):
            raise ValueError('invalid QUIC resume offset')
            
        if offset > 0 and not getattr(reader, 'supportsRange', False):
            raise RuntimeError('this source cannot resume a QUIC transfer')

        encryptor = None
        if self.session.config.e2eeEnabled:
            chunkSize = self.session.e2eeManager.chunkSize
            readStart, _discardLeading = CryptoHelper.alignChunkStart(offset, chunkSize)
            startChunkIndex = readStart // chunkSize
            encryptor = self.session.e2eeManager.createEncryptor(
                fileName=name,
                fileSize=size,
                startChunkIndex=startChunkIndex,
                saveTags=True,
            )
            plaintextReader = encryptor.buildReader(reader)
        else:
            chunkSize = TRANSFER_CHUNK_SIZE
            readStart = offset
            plaintextReader = reader

        checksumSession = self.session.checksumStore.begin(
            transport='quic', e2ee=bool(encryptor)
        )
        
        shouldCommitChecksum = offset == 0
        completed = False
        plainEnd = readStart
        progressThrottler = Throttler(interval=1.0)

        try:
            for plainData in plaintextReader.iterChunks(chunkSize, start=readStart):
                if not plainData:
                    continue
                    
                plainEnd += len(plainData)
                wireData = encryptor.encryptChunk(plainData) if encryptor else plainData
                checksumSession.update(wireData)

                logicalTransferred = max(offset, plainEnd)
                if size is not None:
                    logicalTransferred = min(logicalTransferred, size)
                    
                self.session.downloadProgressStore.update(
                    transferState.downloadId, logicalTransferred
                )
            
                transferState.progress.update(
                    logicalTransferred, extraText=_('P2P QUIC')
                )

                if progressThrottler.shouldTrigger():
                    now = time.time()
                    duration = now - transferState.startedAt
                    speed = int(max(0, logicalTransferred - offset) / duration) if duration > 0 else 0
                    percentage = (logicalTransferred * 100.0 / size) if size and size > 0 else 0
                    
                    FFLEvent.p2pTransferProgress.trigger(
                        shareId=self.session.uid,
                        downloadId=transferState.downloadId,
                        bytesTransferred=logicalTransferred,
                        totalBytes=size,
                        percentage=percentage,
                        speed=speed,
                        connectionType=TransferTransport.P2P_QUIC.value,
                        elapsedTime=duration,
                        estimatedRemaining=((size - logicalTransferred) / speed)
                        if (speed > 0 and size) else None,
                    )

                yield wireData

            completed = True
            if shouldCommitChecksum:
                checksumSession.commit()
        finally:
            if not completed or not shouldCommitChecksum:
                if not checksumSession.isClosed:
                    checksumSession.abort()

    def _waitForClientComplete(self, transferState):
        """Block for the client's POST /complete ACK, while the client stays
        active, before the caller tears the session down.

        Without this, doAfterDownload()'s shutdown can race the client's
        still-in-flight E2EE tag fetch or checksum verification -- both run
        over the HTTPS control plane strictly *after* the raw QUIC byte
        stream finishes -- leaving the client with a 503/404 on that
        follow-up request instead of a completed, verified download. Mirrors
        bases.Server.DownloadHandler._waitForHTTPDownloadComplete, keyed by
        the P2PTransferIdentity both peers share.
        """
        completed = self.session.httpDownloadCompletionStore.wait(transferState.downloadId)
        if not completed:
            logger.debug(f'QUIC download complete ACK not received for {transferState.downloadId[:8]}, proceeding')

    def _startTransfer(self, offset, transferState):
        name, size, _reader = self._fileInfo()
        transferState.startedAt = time.time()
        transferState.progress = self._createProgress(size, offset)

        self.session.downloadProgressStore.register(transferState.downloadId, size)
        self.session.httpDownloadCompletionStore.register(transferState.downloadId, size)

        FFLEvent.p2pTransferStarted.trigger(
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            shareId=self.session.uid,
            downloadId=transferState.downloadId,
            connectionType=TransferTransport.P2P_QUIC.value,
            clientInfo={'transport': 'ice-udp/quic'},
            resumeOffset=offset,
            fileSize=size,
            fileName=name,
        )

        yield from self._iterWireChunks(offset, transferState)

    def __call__(self, udpTransport):
        _name, size, _reader = self._fileInfo()
        transferState = self._TransferState(
            P2PTransferIdentity.fromQUICCertificate(udpTransport.quicCredentials.certificate)
        )
        completed = False
        quicServer = QUICFileServer(udpTransport)

        try:
            result = quicServer.serve(
                lambda offset: self._startTransfer(offset, transferState),
                timeout=self.timeout,
                closeTimeout=15,
            )
            offset = result['offset']
            duration = time.time() - transferState.startedAt
            bytesTransferred = max(0, (size - offset)) if size is not None else 0
            averageSpeed = int(bytesTransferred / duration) if duration > 0 else 0

            if not result['cleanClose']:
                raise ConnectionError('QUIC stream did not close cleanly')

            if transferState.progress is not None:
                transferState.progress.update(
                    size if size is not None else transferState.progress.transferred,
                    forceLog=True,
                    extraText=_('P2P QUIC'),
                    forceFinish=True,
                )
            completed = True

            FFLEvent.p2pTransferCompleted.trigger(
                shareId=self.session.uid,
                downloadId=transferState.downloadId,
                bytesTransferred=bytesTransferred,
                duration=duration,
                averageSpeed=averageSpeed,
                connectionType=TransferTransport.P2P_QUIC.value,
                clientInfo={'transport': 'ice-udp/quic'},
            )

            self._waitForClientComplete(transferState)

            if self.server is not None:
                self.server.doAfterDownload(self.session.uid)

            flushPrint(_(
                'Finish transfer {sizeDisplay} for [#{downloadId}], '
                'please wait for the recipient to finish downloading before you close the application..\n'
            ).format(
                sizeDisplay=formatSize(
                    transferState.progress.transferred
                    if transferState.progress else bytesTransferred
                ),
                downloadId=transferState.downloadId[:5],
            ))
                
            return result
        except Exception as error:
            if not transferState.started:
                # The downloader answered the offer but took another path (it
                # tries TCP after answering), so this QUIC session was never used.
                logger.debug(f'Unused QUIC session for {self.session.uid[:8]} closed: {error}')
                return None

            FFLEvent.p2pTransferFailed.trigger(
                shareId=self.session.uid,
                downloadId=transferState.downloadId,
                reason='p2p-quic-failed',
                error=str(error),
                connectionType=TransferTransport.P2P_QUIC.value,
            )
        
            raise
        finally:
            if transferState.progress is not None:
                transferState.progress.finishBar(complete=completed)
                
            quicServer.close()

            self.session.downloadProgressStore.unregister(transferState.downloadId)
            self.session.httpDownloadCompletionStore.unregister(transferState.downloadId)


class P2PPublication:
    """One downloader's direct-P2P offer and the publisher behind it (ICE
    agent, UDP socket and port mapping, QUIC credentials).

    A publisher serves at most one UDP/QUIC transfer, so it is closed as soon
    as it cannot be used any more: at once when ffl-p2p could not set up its
    UDP side, when its offer goes unanswered for OFFER_TTL_SECONDS, or once
    its UDP side has resolved, whether by a transfer or by the downloader
    taking another path.
    """

    OFFER_TTL_SECONDS = getEnv('P2P_OFFER_TTL_SECONDS', 30)

    class State(IntEnum):
        OFFERED = 1
        ANSWERED = 2
        CLOSED = 3

    def __init__(self, publisher, udpHandler, onClose):
        self.publisher = publisher
        self._udpHandler = udpHandler
        self._onClose = onClose
        self._lock = threading.Lock()
        self._state = self.State.OFFERED
        self._expiry = threading.Timer(self.OFFER_TTL_SECONDS, self._closeFrom, args=({self.State.OFFERED},))
        self._expiry.daemon = True
        self._expiry.start()

    @property
    def sessionId(self):
        return self.publisher.sessionId

    def _closeFrom(self, states):
        with self._lock:
            if self._state not in states:
                return

            self._state = self.State.CLOSED

        self._expiry.cancel()
        self.publisher.close()
        self._onClose(self)

    def close(self):
        self._closeFrom({self.State.OFFERED, self.State.ANSWERED})

    def createOffer(self):
        offer = self.publisher.createOffer()
        if offer.udpDescription is None:
            # No QUIC transfer can follow; the share's own TCP endpoints still serve this downloader.
            self.close()

        return offer

    def _serveUDP(self):
        try:
            transport = self.publisher.waitForUDP()
            if transport is None:
                logger.debug(f'P2P offer {self.sessionId[:8]} was answered but UDP never connected')
                return

            try:
                self._udpHandler(transport)
            finally:
                transport.close()
        except Exception as error:
            # The handler has already reported the failed transfer itself.
            logger.warning(f'P2P UDP transfer for offer {self.sessionId[:8]} failed: {error}')
        finally:
            self.close()

    def accept(self, answer):
        with self._lock:
            if self._state != self.State.OFFERED:
                raise ValueError(f'P2P offer {self.sessionId[:8]} is no longer open')

            self.publisher.acceptAnswer(answer)
            self._state = self.State.ANSWERED

        self._expiry.cancel()
        threading.Thread(target=self._serveUDP, name=f'ffl-p2p-udp-{self.sessionId[:8]}', daemon=True).start()


class P2PDirectTCPEndpoints:
    """The share's direct-TCP endpoints and their port mapping.

    They expose the share's own HTTP server rather than a per-downloader
    resource, so the share keeps them for its whole lifetime; short-lived
    publishers advertise them instead of mapping the same port again, and
    closing a publisher never removes a mapping a TCP download still uses.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._publisher = None
        self._endpoints = None

    def resolve(self, port, localHosts, path, usePortMapping, useTLS):
        with self._lock:
            if self._endpoints is None:
                self._publisher = TCPPublisher(
                    port, usePortMapping=usePortMapping, localHosts=localHosts, path=path, useTLS=useTLS
                )
                self._endpoints = self._publisher.endpoints()

            return self._endpoints

    def close(self):
        with self._lock:
            if self._publisher is not None:
                self._publisher.close()

            self._publisher = None
            self._endpoints = None


class P2PPublications:
    """Everything a share publishes for direct P2P: its TCP endpoints and the
    outstanding per-downloader publications, keyed by signaling sessionId."""

    def __init__(self):
        self.tcpEndpoints = P2PDirectTCPEndpoints()
        self._lock = threading.Lock()
        self._publications = {}

    def _remove(self, publication):
        with self._lock:
            self._publications.pop(publication.sessionId, None)

    def open(self, publisher, udpHandler):
        """Register `publisher` and return its offer; `udpHandler(transport)`
        serves the transfer if its downloader connects over UDP."""
        publication = P2PPublication(publisher, udpHandler, onClose=self._remove)
        with self._lock:
            self._publications[publication.sessionId] = publication

        try:
            return publication.createOffer()
        except Exception:
            publication.close()
            raise

    def get(self, sessionId):
        with self._lock:
            return self._publications.get(sessionId)

    def close(self):
        with self._lock:
            publications = list(self._publications.values())

        for publication in publications:
            publication.close()

        self.tcpEndpoints.close()


class P2PQUICFallbackError(RuntimeError):
    """Carries the output offset when a QUIC transfer hands off after the
    direct transport was already established."""

    def __init__(self, error: Exception, bytesWritten: int):
        super().__init__(str(error))
        self.bytesWritten = bytesWritten


class P2PDownloadMixin:
    """Try direct P2P once; TCP reuses HTTP, UDP carries bulk data over QUIC."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.p2pTimeout = getEnv('P2P_CONNECT_TIMEOUT', 1.5)
        self.p2pQUICReadTimeout = getEnv('P2P_QUIC_READ_TIMEOUT', 600)
        self.p2pTransportPreference = getEnv('P2P_TRANSPORT_PREFERENCE', 'auto')
        self.debugSimulateQUICFailure = getEnv('P2P_CLI_SIMULATE_QUIC_FAILURE', False)
        self.debugSimulateQUICPreflightFailure = getEnv('P2P_CLI_SIMULATE_QUIC_PREFLIGHT_FAILURE', False)
        self.debugQUICFailureAfterBytes = getEnv('P2P_CLI_QUIC_FAILURE_AFTER_BYTES', 50000)
        self.debugQUICFailureDelaySeconds = getEnv('P2P_CLI_QUIC_FAILURE_DELAY_SECONDS', 0)
        self.debugSimulateTLSPinMismatch = getEnv('P2P_CLI_SIMULATE_TLS_PIN_MISMATCH', False)

        if self.p2pTransportPreference not in {'auto', 'tcp', 'udp'}:
            raise ValueError("P2P_TRANSPORT_PREFERENCE must be 'auto', 'tcp', or 'udp'")

    def _maybeSimulateQUICFailure(self, bytesWritten):
        """Test hook: fail as if the transport died once
        P2P_CLI_QUIC_FAILURE_AFTER_BYTES has been reached, so download tests
        can exercise the P2P->WebRTC->HTTP fallback chain without depending
        on a genuinely flaky network.

        P2P_CLI_QUIC_FAILURE_DELAY_SECONDS makes it a stall first: the receiver
        hangs that long and then fails, like the idle timeout of a transport
        that went silent, so the HTTP fallback starts long after the transfer
        stopped (while a stdin producer has since finished, for one)."""
        if not self.debugSimulateQUICFailure or bytesWritten < self.debugQUICFailureAfterBytes:
            return

        time.sleep(self.debugQUICFailureDelaySeconds)
        raise RuntimeError(f'Debug: Simulated QUIC transfer failure at {bytesWritten} bytes')

    def _maybeSimulateQUICPreflightFailure(self):
        """Test hook: fail the way metadata/output-path/resume setup would,
        before any QUIC byte could be received."""
        if self.debugSimulateQUICPreflightFailure:
            raise RuntimeError('Debug: Simulated QUIC pre-flight failure')

    def _maybeSimulateTLSPinMismatch(self, sha256Fingerprint):
        """Test hook: pin a fingerprint the share's certificate cannot match,
        as if the direct endpoint were impersonated by someone else."""
        return '00' * 32 if self.debugSimulateTLSPinMismatch else sha256Fingerprint

    def _secureDirectTCP(self, transport):
        """Pin the download to the certificate `transport` was authenticated
        with and return its status text.

        ffl-p2p already verified the pin from the share's offer before sending
        anything to the direct endpoint, and never probes a plaintext one when
        the share link is HTTPS; the download's own requests keep that pin.
        """
        if not transport.secure:
            return 'Using P2P TCP download...'

        self.pinCertificate(
            f'https://{urlsplit(transport.baseURL).netloc}/',
            self._maybeSimulateTLSPinMismatch(transport.certificateFingerprint),
        )
        return 'Using P2P TCP/TLS download...'

    def _downloadViaQUIC(
        self,
        connection,
        urlInfo,
        outputPath,
        credentials,
        resume,
        e2eeContext,
        pickupCode,
        proof,
        checksumAlgorithm=DEFAULT_CHECKSUM_ALGORITHM,
    ):
        """Receive one FFL file over the already-selected ICE/UDP transport.

        HTTPS remains the authenticated control plane for metadata, E2EE tag
        retrieval and checksum publication.  Only the bulk byte stream moves to
        QUIC.  For E2EE the QUIC payload deliberately uses the same ciphertext
        semantics as HTTP: the sender saves per-chunk tags and the existing
        HTTPStreamDecryptor fetches/verifies them over the control plane.  This
        also preserves the existing unaligned-resume behavior.
        """
        self._notifyTransport(TransferTransport.P2P_QUIC.value)

        # Anything failing before the first received byte must fall back too, so
        # the whole setup is guarded, not just the transfer loop.
        totalDownloaded = 0
        client = None

        try:
            self._maybeSimulateQUICPreflightFailure()

            authExtra = {}
            if pickupCode:
                authExtra['X-FFL-Pickup'] = pickupCode
            if proof:
                authExtra['X-FFL-Proof'] = proof
            
            headers = self._makeHeaders(credentials, authExtra if authExtra else None)

            # Metadata/auth stay on the original public HTTPS URL.  Do not perform
            # HEAD against the direct UDP path; it is intentionally not HTTP/3.
            fileSize, fileName, _metadataHeaders = self._getRemoteMetadata(
                urlInfo.baseURL, headers, isGenericURL=False
            )
            finalOutputPath = self._resolveOutputPath(outputPath, fileName)
            resumePosition = self._handleResumeLogic(finalOutputPath, fileSize, resume)
            verifyChecksum = self._shouldVerifyChecksum(urlInfo, resumePosition)

            if self._isPositiveSize(fileSize) and resumePosition >= fileSize:
                return self._finishAlreadyComplete(fileSize, resumePosition, finalOutputPath)

            if resumePosition > 0 and self._isPositiveSize(fileSize):
                self.loggerCallback(_("Resuming download from {resumePos} / {totalSize}").format(
                    resumePos=formatSize(resumePosition), totalSize=formatSize(fileSize)
                ))

            progress = self._ensureProgress(fileSize, _("P2P QUIC download"), resumePosition)
            checksumState = self._createTransferChecksumState(verifyChecksum, checksumAlgorithm)
            client = QUICFileClient(connection.transport)
            totalDownloaded = resumePosition

            # The HTTP decryptor is intentional: QUIC transports the exact same
            # encrypted chunk payload as HTTP, while tag fetching remains HTTPS.
            streamDecryptor = (
                self.e2eeClient.createHTTPDecryptor(e2eeContext, resumePosition)
                if e2eeContext else None
            )

            mode = 'ab' if resumePosition > 0 else 'wb'
            outputContext = (
                contextlib.nullcontext(sys.stdout.buffer)
                if finalOutputPath == '-'
                else open(finalOutputPath, mode)
            )

            self._maybeSimulateQUICFailure(totalDownloaded)

            with outputContext as output:
                for wireData in client.iterDownload(
                    offset=resumePosition,
                    timeout=self.p2pQUICReadTimeout,
                ):
                    if not wireData:
                        continue

                    self._updateTransferChecksumState(checksumState, wireData)

                    data = streamDecryptor.processChunk(wireData) if streamDecryptor else wireData
                    if data:
                        output.write(data)
                        totalDownloaded += len(data)
                        progress.update(totalDownloaded, extraText='P2P QUIC')
                        self._maybeSimulateQUICFailure(totalDownloaded)

                if streamDecryptor:
                    tail = streamDecryptor.flush()
                    if tail:
                        output.write(tail)
                        totalDownloaded += len(tail)
                        progress.update(totalDownloaded, extraText='P2P QUIC')

            # Match the HTTP completion lifecycle: close/flush the output, check
            # final size, and verify the control-plane checksum before telling
            # the sender it may tear down the share session.
            finalSize = totalDownloaded if finalOutputPath == '-' else os.path.getsize(finalOutputPath)
            if self._isPositiveSize(fileSize) and finalSize != fileSize:
                raise RuntimeError(f'QUIC download incomplete: {finalSize} != {fileSize} bytes')

            progress.update(finalSize, forceLog=True, extraText='P2P QUIC')
            self._finishProgress()

            if verifyChecksum:
                self._verifyTransferChecksum(
                    urlInfo.baseURL,
                    self._createAuthHeaders(credentials),
                    checksumState,
                    'quic',
                )

            # Tell the sender it may tear down the share session now that this
            # download's own post-processing (E2EE tag flush above, checksum
            # verification just above) is actually done -- not merely once the
            # raw QUIC byte stream reported clean close. Reuses the same
            # /complete ACK as the HTTP path.
            self._notifyHTTPDownloadComplete(
                urlInfo.baseURL,
                P2PTransferIdentity.fromQUICCertificate(connection.transport.quicCertificate),
                credentials,
                finalSize,
            )

            logger.debug(f'P2P QUIC download completed: {finalOutputPath}')
            return finalOutputPath
        except Exception as error:
            self._finishProgress(complete=False)
            raise P2PQUICFallbackError(error, totalDownloaded) from error
        finally:
            if client:
                client.close()

    def downloadFile(self, url, outputPath=None, resume=False, downloadAuth=None):
        self._validateOutputPath(outputPath)
        credentials, pickupCode, recipientPrivateKey, encryptionKey = self._getDownloadAuthValues(downloadAuth)

        ctx = self._resolveDownloadContext(url, credentials, recipientPrivateKey, encryptionKey)
        urlInfo = ctx['urlInfo']

        webRTCDebugEnabled = (
            self.debugSimulateIceFailure or self.debugSimulateStall or
            self.debugSimulateDropBeforeFirstPayload or self.debugSimulateConnectionHang
        )

        canUseP2P = (
            isP2PAvailable() and not webRTCDebugEnabled and
            not urlInfo.isGenericURL and urlInfo.supportsWebRTC
        )

        settingsGetter = SettingsGetter.getInstance()

        skipWebRTC = False
        if canUseP2P:
            # Use a browser-like User-Agent (not just auth headers) because the
            # P2P signaling request goes straight to urllib.request with no UA
            # override; Cloudflare's bot management flags the default
            # "Python-urllib/x.y" signature and blocks it with a 403 (error
            # 1010, browser_signature_banned) before it reaches our server.
            headers = self._makeHeaders(credentials)
            if pickupCode:
                headers['X-FFL-Pickup'] = pickupCode
            if ctx['proof']:
                headers['X-FFL-Proof'] = ctx['proof']

            connection = None
            try:
                self.loggerCallback(self._STATUS_CONNECTING)
                self.loggerCallback('Attempting P2P download...')

                # Connection-establishment failures fall back below. A QUIC
                # transfer failure after bytes were already written also falls
                # back, but only to HTTP (via P2PQUICFallbackError.bytesWritten),
                # since only an HTTP Range request can safely continue without
                # corrupting or duplicating what was already written.
                try:
                    connection = P2PConnector(
                        configuration=P2PConfiguration.createICEConfiguration(),
                        useUDPPortMapping=settingsGetter.portMappingEnabled,
                    ).connect(
                        urlInfo.baseURL,
                        preference=self.p2pTransportPreference,
                        timeout=self.p2pTimeout,
                        headers=headers,
                    )
                except InterruptedError:
                    raise
                except P2PConnectivityTimeout as error:
                    # Every direct UDP ICE candidate pair failed to connect. Skip
                    # another ICE attempt via WebRTC and go straight to HTTP.
                    logger.warning(
                        f'P2P direct UDP connectivity timed out, skipping WebRTC fallback: {error}'
                    )
                    skipWebRTC = True
                except Exception as error:
                    logger.warning(f'P2P direct connection unavailable, falling back: {error}')
                else:
                    if connection and connection.transportName == 'tcp':
                        try:
                            directURL = connection.transport.baseURL
                            self.loggerCallback(self._secureDirectTCP(connection.transport))
                            
                            return self._downloadViaHTTP(
                                directURL, outputPath, credentials, None, resume,
                                e2eeContext=ctx['e2eeContext'], urlInfo=replace(urlInfo, baseURL=directURL),
                                pickupCode=pickupCode, proof=ctx['proof'],
                                checksumAlgorithm=ctx['checksumAlgorithm'],
                                progressLabel=_('P2P TCP'),
                                transport=TransferTransport.P2P_TCP.value,
                            )
                        except InterruptedError:
                            raise
                        except Exception as error:
                            # Preserve the existing TCP-direct fallback policy.
                            logger.warning(
                                f'P2P direct TCP download unavailable, falling back: {error}'
                            )

                    if connection and connection.transportName == 'udp':
                        self.loggerCallback('Using P2P UDP/QUIC download...')
                        try:
                            return self._downloadViaQUIC(
                                connection,
                                urlInfo,
                                outputPath,
                                credentials,
                                resume,
                                ctx['e2eeContext'],
                                pickupCode,
                                ctx['proof'],
                                ctx['checksumAlgorithm'],
                            )
                        except InterruptedError:
                            raise
                        except P2PQUICFallbackError as error:
                            logger.exception(
                                'P2P UDP/QUIC transfer failed after the direct transport '
                                'was established at %d bytes (%s): %s',
                                error.bytesWritten,
                                type(error.__cause__ or error).__name__,
                                error,
                            )
                            if error.bytesWritten > 0:
                                # Bytes already reached the output; only an HTTP
                                # Range request can safely continue without
                                # corrupting or duplicating them -- the same
                                # resume path WebRTC's own mid-transfer fallback
                                # already uses.
                                return self._fallbackToHTTP(
                                    url, outputPath, credentials, resume, error,
                                    ctx['e2eeContext'], urlInfo, ctx['checksumAlgorithm'],
                                    pickupCode, ctx['proof'], error.bytesWritten,
                                )
                            
                            # Nothing reached the output yet: as safe to retry
                            # via WebRTC as any other connection-establishment
                            # failure, so fall through to the normal chain below.
            finally:
                if connection:
                    # Preserve a real transfer exception if connection cleanup also
                    # fails while that exception is already propagating.
                    preservingError = sys.exc_info()[0] is not None
                    try:
                        connection.close()
                    except Exception:
                        if preservingError:
                            logger.exception(
                                'P2P connection cleanup failed while preserving an earlier error'
                            )
                        else:
                            raise

        return self._downloadWithResolvedContext(
            url, outputPath, credentials, resume, pickupCode, ctx, skipWebRTC=skipWebRTC
        )
