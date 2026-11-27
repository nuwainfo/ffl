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
import importlib
import logging
import platform
import sys
import threading
import json
import inspect
import functools
import secrets
import string
import time

# While Sentry (error tracking) is included, error reporting is strictly disabled by default.
# No crash logs or diagnostic data are sent to us unless you explicitly
# run with --enable-reporting to help debug a specific issue.
# Please see [Privacy & Security] section in README.md
import sentry_sdk

from pathlib import Path
from enum import Enum

from signalslot import Signal

# Strictly disabled by default, Please see [Privacy & Security] section in README.md
from sentry_sdk.integrations.logging import SentryHandler, LoggingIntegration
from sentry_sdk.integrations import atexit as sentryAtexit

PUBLIC_VERSION = '4.2.5'

PUBLIC_REVISION = "$Revision: 20243 $"[11:-2] # UPDATE: flag to update this!

# Map string levels to logging constants for standard level names
LOG_LEVEL_MAPPING = {'DEBUG': logging.DEBUG, 'INFO': logging.INFO, 'WARNING': logging.WARNING, 'ERROR': logging.ERROR}


def configureGlobalLogLevel(logLevel, logFile=None):
    """
    Configure the global logging level for the application.
    This affects all loggers created via getLogger().

    Args:
        logLevel: Logging level (logging.DEBUG, logging.INFO, etc.)
        logFile: When given, logs are appended (UTF-8) to this file instead of the console.
            Raises OSError if the file cannot be opened.
    """
    rootLogger = logging.getLogger()
    rootLogger.setLevel(logLevel)

    if logFile:
        logPath = os.path.abspath(logFile)
        # File only: drop console handlers so DEBUG output stays out of the terminal.
        # FileHandler subclasses StreamHandler, so it must be excluded explicitly.
        for handler in list(rootLogger.handlers):
            if isinstance(handler, logging.StreamHandler) and not isinstance(handler, logging.FileHandler):
                rootLogger.removeHandler(handler)

        if not any(
            isinstance(handler, logging.FileHandler) and handler.baseFilename == logPath
            for handler in rootLogger.handlers
        ):
            rootLogger.addHandler(logging.FileHandler(logPath, mode='a', encoding='utf-8'))
    elif not rootLogger.handlers:
        rootLogger.addHandler(logging.StreamHandler())

    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(name)s: %(message)s')
    for handler in rootLogger.handlers:
        if isinstance(handler, logging.StreamHandler) and not isinstance(handler, SentryHandler):
            handler.setLevel(logLevel)
            handler.setFormatter(formatter)


if os.getenv('FFL_LOGGING_LEVEL'):
    logLevel = LOG_LEVEL_MAPPING.get(os.getenv('FFL_LOGGING_LEVEL').upper())
    configureGlobalLogLevel(logLevel)

if os.getenv('FFL_PUBLIC_VERSION'):
    PUBLIC_VERSION = os.environ['FFL_PUBLIC_VERSION']
    logging.info(f'[WARN] FFL_PUBLIC_VERSION is set to {PUBLIC_VERSION}, TEST PURPOSE ONLY.')

if os.getenv('FFL_PUBLIC_REVISION'):
    PUBLIC_REVISION = int(os.environ['FFL_PUBLIC_REVISION'])
    logging.info(f'[WARN] FFL_PUBLIC_REVISION is set to {PUBLIC_REVISION}, TEST PURPOSE ONLY.')


def getLogger(name, version=PUBLIC_VERSION, reinitialize=False):
    """
    Get a logger with Sentry integration. Uses Sentry's own initialization state to avoid duplicate setup.
    SENTRY_DSN is loaded dynamically via SecretGetter and cached transparently.

    Sentry is skipped when CONDA_PREFIX is part of sys.executable, meaning Python itself
    is running from inside a conda environment (development mode).

    Args:
        name: Logger name
        version: Version string for logging context
        reinitialize: If True, reinitialize Sentry and add handlers to all existing loggers
    """
    logger = None
    developmentMode = False

    try:
        # Check if Sentry is already initialized using Sentry's own state
        notInit = not sentry_sdk.Hub.current or not sentry_sdk.Hub.current.client
        sentryInitialized = False

        if notInit or reinitialize:
            secretGetter = SecretGetter.getInstance()
            sentryDsn = secretGetter.get('SENTRY_DSN')
            
            # Skip Sentry when running from source: sys.executable sits inside the active
            # conda environment, meaning we are running 'python FFL.py' directly.
            # Built executables (PyInstaller / PyApp) live outside CONDA_PREFIX even
            # when the user has a conda env activated in their shell.
            condaPrefix = os.getenv('CONDA_PREFIX')
            if condaPrefix and condaPrefix in sys.executable:
                sentryDsn = None      
                developmentMode = True

            if sentryDsn:
                # Override default_callback to suppress "sentry is attempting to send pending events..." message
                sentryAtexit.default_callback = lambda pending, timeout: None

                # Initialize Sentry once
                sentry_sdk.init(
                    dsn=sentryDsn,
                    default_integrations=False,
                    integrations=[
                        LoggingIntegration(),
                        sentryAtexit.AtexitIntegration(),
                    ],
                )
                sentryInitialized = True

                # If reinitializing, add Sentry handler to all existing loggers
                if reinitialize:
                    extra = {'version': version or 'unknown'}
                    formatter = logging.Formatter('%(asctime)s version[%(version)s] : %(message)s')

                    # Update root logger
                    rootLogger = logging.getLogger()
                    if not any(isinstance(h, SentryHandler) for h in rootLogger.handlers):
                        syslog = SentryHandler()
                        syslog.setFormatter(formatter)
                        rootLogger.addHandler(syslog)

                    # Update all existing loggers
                    for loggerName in logging.Logger.manager.loggerDict:
                        existingLogger = logging.getLogger(loggerName)
                        if hasattr(existingLogger, 'handlers'):
                            if not any(isinstance(h, SentryHandler) for h in existingLogger.handlers):
                                syslog = SentryHandler()
                                syslog.setFormatter(formatter)
                                existingLogger.addHandler(syslog)

        # Create logger
        logger = logging.getLogger(name)

        # Add Sentry handler if not already present (skip in dev mode — Sentry not initialized)
        if not developmentMode and not any(isinstance(h, SentryHandler) for h in logger.handlers):
            extra = {'version': version or 'unknown'}
            formatter = logging.Formatter('%(asctime)s version[%(version)s] : %(message)s')

            syslog = SentryHandler()
            syslog.setFormatter(formatter)
            logger.addHandler(syslog)
            logger = logging.LoggerAdapter(logger, extra)

        if sentryInitialized:
            logger.debug(f'Sentry initialized with DSN: {sentryDsn}')

        if developmentMode:
            logger.debug(f"Sentry skipped: running inside conda env {os.getenv('CONDA_PREFIX')}")

        return logger

    except Exception as e:
        fallbackLogger = logging.getLogger(name)

        # If Sentry setup fails, log the error and continue with standard logging
        fallbackLogger.warning(f"Failed to initialize Sentry: {e}")

        return fallbackLogger


def classForName(qualifiedName):
    """
    Get a class or module by its fully qualified name.
    """
    if not isinstance(qualifiedName, str):
        qualifiedName = str(qualifiedName)

    if '.' not in qualifiedName:
        return __import__(qualifiedName)

    parts = qualifiedName.split('.')
    moduleName = ".".join(parts[:-1])
    module = __import__(moduleName, fromlist=[parts[-1]])

    try:
        return getattr(module, parts[-1])
    except AttributeError:
        raise ImportError(f"Unable to import '{qualifiedName}'.")


class Singleton:
    """
    Thread-safe singleton base class that can be inherited by other classes.
    Provides the standard singleton pattern with thread safety and getInstance() method.
    Uses template method pattern where subclasses override initialize() for custom initialization.
    """

    _instances = {}
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        if cls not in cls._instances:
            with cls._lock:
                if cls not in cls._instances:
                    cls._instances[cls] = super().__new__(cls)
        return cls._instances[cls]

    def __init__(self, *args, **kwargs):
        """
        Constructor that handles the _initialized pattern common to singletons.
        Only calls initialize() once for the lifetime of the singleton.
        Passes all arguments to the initialize method.
        """
        if not hasattr(self, '_initialized'):
            self.initialize(*args, **kwargs)
            self._initialized = True

    def initialize(self, *args, **kwargs):
        """
        Template method for subclasses to override for custom initialization.
        This method is called only once when the singleton instance is first created.
        Receives all arguments passed to __init__.
        """
        pass

    @classmethod
    def getInstance(cls):
        """
        Static access method for the singleton instance.
        """
        if cls not in cls._instances:
            cls()
        return cls._instances[cls]


class EventTiming(Enum):
    """Constants for event timing phases"""
    BEFORE = "BEFORE"
    AFTER = "AFTER"


class EventService(Singleton):
    """
    This service provides a mechanism to dispatch events to all components.
    It is implemented as a thread-safe singleton and uses the 'signalslot'
    library to manage signal dispatching.
    """

    def initialize(self):
        """
        Initialize the EventService with signal storage.
        """
        self.signals = {}
        # Auto-register wildcard event '*' for subscribing to all events
        self.register('*')

    def _getSignalObjects(self, event):
        """
        Get the internal Signal objects for an event.
        """
        return self.signals.get(event)

    def _normalizeTiming(self, timing):
        """
        Normalize timing parameter to EventTiming enum value.
        """
        if timing is None:
            return None

        if isinstance(timing, EventTiming):
            return timing

        if isinstance(timing, str):
            try:
                return EventTiming(timing.upper())
            except ValueError:
                raise ValueError(f"Invalid timing value: '{timing}'. Must be 'BEFORE' or 'AFTER'.")

        raise ValueError(f"Timing must be EventTiming enum, string, or None. Got: {type(timing)}")

    def trigger(self, event, *args, **kwargs):
        """
        Trigger an event, calling all connected observers (slots).

        Also triggers wildcard ('*') subscribers with the event name as first parameter.
        Note: '*' is a special wildcard event for subscription only and cannot be triggered.
        """
        # Wildcard '*' is subscription-only, not triggerable
        if event == '*':
            return

        timing = kwargs.pop('timing', None)
        normalizedTiming = self._normalizeTiming(timing)

        def _exec(event, *args, **kwargs):
            signalObjects = self._getSignalObjects(event)
            if not signalObjects: # Invalid event.
                return

            beforeSignal, afterSignal = signalObjects

            if normalizedTiming in (EventTiming.BEFORE, None):
                beforeSignal.emit(*args, **kwargs)

            if normalizedTiming in (EventTiming.AFTER, None):
                afterSignal.emit(*args, **kwargs)

        _exec(event, *args, **kwargs)
        _exec('*', *args, **{**{'eventName': event}, **kwargs})

    def isRegistered(self, event):
        """
        Check if an event is registered.
        """
        return event in self.signals

    def register(self, event):
        """
        Register a new event by creating Signal objects for it.
        """
        if self.isRegistered(event):
            return False

        self.signals[event] = (Signal(), Signal())
        return True

    def unregister(self, event):
        """
        Unregister an event and disconnect all its observers.
        """
        if not self.isRegistered(event):
            return False

        beforeSignal, afterSignal = self.signals[event]
        beforeSignal._slots.clear()
        afterSignal._slots.clear()
        del self.signals[event]
        return True

    def attach(self, event, trigger):
        """
        Attach an event to a function or method.
        """
        if event == '*':
            raise KeyError(f"* attach is not supported.")

        if not self.isRegistered(event):
            raise KeyError(f"Event '{event}' is not registered yet!")

        qualifiedName = getattr(trigger, '__qualname__', '')
        isPotentialMethod = inspect.isfunction(trigger) and '.' in qualifiedName

        @functools.wraps(trigger)
        def wrapper(*args, **kwargs):
            context = {'args': args, 'kwargs': kwargs, 'event': wrapper.event}

            argSpec = inspect.getfullargspec(trigger)
            for i, argName in enumerate(argSpec.args):
                if i < len(args):
                    context[argName] = args[i]
            context.update(kwargs)

            sender = args[0] if isPotentialMethod and args else None

            self.trigger(event, sender=sender, context=context, timing=EventTiming.BEFORE)

            if 'return' not in context:
                context['return'] = trigger(*args, **kwargs)

            self.trigger(event, sender=sender, context=context, timing=EventTiming.AFTER)

            return context['return']

        wrapper.event = event
        wrapper.bak = trigger
        wrapper.events = getattr(trigger, 'events', ()) + (event,)

        if inspect.ismethod(trigger) and getattr(trigger, '__self__', None) is not None:
            setattr(trigger.__self__, trigger.__name__, wrapper)
        elif isPotentialMethod:
            module = classForName(trigger.__module__)
            className = qualifiedName.split('.')[0]
            cls = getattr(module, className)
            setattr(cls, trigger.__name__, wrapper)
        else:
            module = classForName(trigger.__module__)
            setattr(module, trigger.__name__, wrapper)

        return wrapper

    def detach(self, event, trigger):
        """
        Detach an event from a wrapped function.
        """
        if not hasattr(trigger, 'bak'):
            raise TypeError(f"'{trigger.__name__}' is not an attached function.")

        if event not in getattr(trigger, 'events', ()):
            raise RuntimeError(f"Event '{event}' is not attached to '{trigger.__name__}'.")

        chain = []
        curr = trigger
        while hasattr(curr, 'bak'):
            chain.append(curr)
            curr = curr.bak
        originalFunction = curr
        chain.reverse()

        newTrigger = originalFunction
        for wrapper in chain:
            if wrapper.event != event:
                newTrigger = self.attach(wrapper.event, newTrigger)

        return newTrigger

    def original(self, attached):
        """
        Get the original callable from a wrapped one.
        """
        f = attached
        while hasattr(f, 'bak'):
            f = f.bak
        return f

    def subscribe(self, event, observer, timing=EventTiming.AFTER, index=-1):
        """
        Subscribe an observer to an event, with full control over execution order.

        Special event '*' (wildcard) subscribes to ALL events. Wildcard subscribers
        receive (eventName, **kwargs) as parameters.
        """
        if not self.isRegistered(event):
            raise KeyError(f"You must register event '{event}' first.")

        normalizedTiming = self._normalizeTiming(timing)
        if normalizedTiming not in (EventTiming.BEFORE, EventTiming.AFTER):
            raise ValueError("Timing must be EventTiming.BEFORE or EventTiming.AFTER.")

        signalObject = self.signals[event][0 if normalizedTiming == EventTiming.BEFORE else 1]

        if observer in signalObject._slots:
            return

        if index == -1:
            signalObject.connect(observer)
        else:
            signalObject._slots.insert(index, observer)

    def unsubscribe(self, event, observer, timing=None):
        """
        Unsubscribe an observer from an event.
        """
        if not self.isRegistered(event):
            return

        timingsToCheck = [self._normalizeTiming(timing)] if timing else [EventTiming.BEFORE, EventTiming.AFTER]

        for t in timingsToCheck:
            if t in (EventTiming.BEFORE, EventTiming.AFTER):
                signalObject = self.signals[event][0 if t == EventTiming.BEFORE else 1]
                if observer in signalObject._slots:
                    signalObject.disconnect(observer)

    def find(self, event, observer, timing=EventTiming.AFTER):
        """
        Find the index of an observer for an event.
        """
        if not self.isRegistered(event):
            return -1

        normalizedTiming = self._normalizeTiming(timing)
        signalObject = self.signals[event][0 if normalizedTiming == EventTiming.BEFORE else 1]

        try:
            return signalObject._slots.index(observer)
        except ValueError:
            return -1

    def registerEventClass(self, eventClass, excludeNames=None):
        """
        Register all Event attributes from an event class.

        Args:
            eventClass: Class containing Event attributes to register
            excludeNames: Optional set/list of attribute names to exclude from registration

        Example:
            eventService.registerEventClass(FFLEvent, excludeNames={'all'})
            eventService.registerEventClass(FeatureEvent)
        """
        if excludeNames is None:
            excludeNames = set()
        elif not isinstance(excludeNames, set):
            excludeNames = set(excludeNames)

        events = [
            getattr(eventClass, name) for name in dir(eventClass)
            if name not in excludeNames and isinstance(getattr(eventClass, name), Event)
        ]
        for event in events:
            self.register(event.key)

        # Sources subscribe only after every event is registered.
        for event in events:
            event.connectSources()


class Event:
    """Simple Event wrapper.

    An event may be declared as the integration of other events: it then
    re-triggers every event of `sources` (payload passed through `normalize`
    when given), so subscribers need not know which source fired.
    """

    def __init__(self, key, sources=(), normalize=None):
        self.key = key
        self.sources = tuple(sources)
        self.normalize = normalize

        self.eventService = EventService.getInstance()

    def connectSources(self):
        """Link this event to its sources (all must be registered). Idempotent;
        also restores the links after subscriptions were cleared."""
        for source in self.sources:
            source.subscribe(self._relay)

    def _relay(self, **eventData):
        self.trigger(**(self.normalize(eventData) if self.normalize else eventData))

    def subscribe(self, observer, timing=EventTiming.AFTER, index=-1):
        return self.eventService.subscribe(self.key, observer, timing=timing, index=index)

    def unsubscribe(self, observer, timing=None):
        return self.eventService.unsubscribe(self.key, observer, timing=timing)

    def trigger(self, *args, **kwargs):
        return self.eventService.trigger(self.key, *args, **kwargs)

    def __eq__(self, other):
        if isinstance(other, Event):
            return self.key == other.key

        return False

    def __hash__(self):
        # Optional: allows Event to be used in sets or as dict keys
        return hash(self.key)


class AddonsManager(Singleton):
    """
    Manages loading and initialization of addons in an ordered, unintrusive way.
    This allows addons to extend Core functionality through the Event system.
    """

    def initialize(self):
        """
        Initialize the AddonsManager with logger and addon tracking lists.
        """
        self.logger = getLogger(__name__)
        self.loadedAddons = []
        self.failedAddons = []
        self.storageLocator = StorageLocator.getInstance()
        self._addonsConfig = None
        self._addonsConfigPath = None
        self._addonsConfigFileFound = False

    def _readAddonsConfig(self):
        """
        Read and cache addons.json config file content, via the same
        StorageLocator.findConfig() lookup every other config file uses.
        Also caches the resolved path (self._addonsConfigPath) so
        _getAddonFolders() can anchor the companion "addons" folder to the
        exact same location, instead of re-deriving it a different way.

        Uses strict=True: this file gates which addon code gets imported and
        executed, so under FFL_STORAGE_LOCATION it must never silently fall
        back to the real machine's ~/.fastfilelink (see findConfig/findStorage).

        Returns:
            dict: Parsed addons.json content, or empty dict if missing/invalid.
        """
        if self._addonsConfig is not None:
            return self._addonsConfig

        self._addonsConfig = {}
        try:
            self._addonsConfigPath = self.storageLocator.findConfig('addons.json', strict=True)
            if os.path.exists(self._addonsConfigPath):
                with open(self._addonsConfigPath, 'r', encoding='utf-8') as f:
                    addonsConfig = json.load(f)

                # Only a valid JSON object counts as "found" (even with no 'disabled' field)
                if isinstance(addonsConfig, dict):
                    self._addonsConfig = addonsConfig
                    self._addonsConfigFileFound = True

        except (json.JSONDecodeError, OSError, UnicodeDecodeError) as e:
            self.logger.debug(f"Could not read addons.json config: {e}")
        except Exception as e:
            self.logger.warning(f"Unexpected error reading addons.json config: {e}")

        return self._addonsConfig

    def _getConfigStringList(self, key):
        """
        Get a validated list of non-empty, stripped strings from an addons.json field.
        Shared by every addons.json array field (disabled, extra_addons, addon_folders).

        Returns:
            list: Valid string entries in declared order, or [] if the field is
                  missing or not an array.
        """
        addonsConfig = self._readAddonsConfig()
        rawValues = addonsConfig.get(key, [])

        if not isinstance(rawValues, (list, tuple)):
            self.logger.warning(f"addons.json '{key}' field should be an array, got: {type(rawValues)}")
            return []

        return [value.strip() for value in rawValues if isinstance(value, str) and value.strip()]

    def getEnabledAddons(self):
        """
        Get the list of enabled addons from addons.__init__ plus any 'extra_addons'
        declared in addons.json, filtered by disabled addons.
        Returns empty list if addons list doesn't exist or can't be imported.

        Disabling Priority (highest to lowest):
        1. addons.json config file: JSON object with "disabled" array containing
           addon names to disable
        2. DISABLE_ADDONS environment variable: Comma-separated list of addon names
           to disable (fallback when no config file)

        Note: If addons.json exists and has a valid "disabled" field, the environment variable is ignored.
        This ensures user config files are authoritative and predictable.

        Extra addon search folders can be declared via addons.json "addon_folders"
        (see _getAddonFolders), and the "addons" folder next to addons.json itself
        (typically ~/.fastfilelink/addons) is always searched if it exists. Addons
        found only in those folders are NOT loaded automatically - they must also
        be explicitly named in addons.json "extra_addons" so that dropping a module
        into a folder can't silently enable it.

        Example addons.json:
        {
            "disabled": ["GUI", "Tunnels"],
            "extra_addons": ["MyCustomAddon"],
            "addon_folders": ["C:/path/to/custom/addons"]
        }
        """
        try:
            self._extendAddonSearchPaths()

            addonsModule = importlib.import_module('addons')
            addonsList = getattr(addonsModule, 'addons', [])

            if not isinstance(addonsList, (list, tuple)):
                raise RuntimeError("addons.addons is not a list")

            addonsList = list(addonsList)
            for extraAddon in self._getExtraAddonNames():
                if extraAddon not in addonsList:
                    addonsList.append(extraAddon)

            # Filter out disabled addons
            disabledAddons = self._getDisabledAddons()
            addonsList = [addon for addon in addonsList if addon not in disabledAddons]

            return addonsList

        except ImportError as e:
            self.logger.debug(f"Could not import addons module: {e}")
            return []

    def _getDisabledAddons(self):
        """
        Get disabled addons from multiple sources with priority:
        1. addons.json config file (highest priority)
        2. DISABLE_ADDONS environment variable (fallback when no config file)

        Returns:
            set: Set of disabled addon names
        """
        validDisabled = self._getConfigStringList('disabled')
        disabledAddons = set(validDisabled)
        if validDisabled:
            self.logger.debug(f"Disabled addons from addons.json: {', '.join(validDisabled)}")

        # Read from DISABLE_ADDONS environment variable (fallback when no valid config file)
        if not self._addonsConfigFileFound:
            envDisabled = os.getenv('DISABLE_ADDONS', '')
            if envDisabled:
                envDisabledList = [addon.strip() for addon in envDisabled.split(',') if addon.strip()]
                if envDisabledList:
                    disabledAddons.update(envDisabledList)
                    self.logger.debug(f"Disabled addons from DISABLE_ADDONS: {', '.join(envDisabledList)}")

        # Log final disabled addons list if any
        if disabledAddons:
            self.logger.info(f"Disabled addons: {', '.join(sorted(disabledAddons))}")

        return disabledAddons

    def _getExtraAddonNames(self):
        """
        Get additional addon names explicitly enabled via addons.json "extra_addons".

        These are addon names not present in the built-in addons.addons list -
        typically addons living in the folders returned by _getAddonFolders().
        Listing a folder alone does not enable any addon in it; the name must
        also appear here, so untrusted files dropped into a searched folder
        can't be loaded without explicit consent.

        Returns:
            list: Addon names to additionally treat as enabled, in declared order.
        """
        extraAddons = self._getConfigStringList('extra_addons')
        if extraAddons:
            self.logger.debug(f"Extra addons from addons.json: {', '.join(extraAddons)}")

        return extraAddons

    def _getAddonFolders(self):
        """
        Get additional addon module search folders:
        1. addons.json "addon_folders" array (user-declared custom paths)
        2. the "addons" folder next to addons.json itself, if it exists -
           wherever findConfig() actually resolved addons.json to (typically
           ~/.fastfilelink), not a separately re-derived location

        Note: a folder being searched does not enable any addon inside it - the
        addon name must still be listed in addons.json "extra_addons" to be loaded
        (see _getExtraAddonNames).

        Returns:
            list: Existing directory paths, in priority order.
        """
        configuredFolders = self._getConfigStringList('addon_folders') # resolves self._addonsConfigPath too
        folders = [os.path.abspath(os.path.expanduser(folder)) for folder in configuredFolders]
        folders.append(os.path.join(os.path.dirname(self._addonsConfigPath), 'addons'))

        existingFolders = [folder for folder in folders if os.path.isdir(folder)]
        if existingFolders:
            self.logger.debug(f"Addon search folders: {', '.join(existingFolders)}")

        return existingFolders

    def _extendAddonSearchPaths(self):
        """
        Extend the addons package's __path__ so importlib.import_module('addons.<name>')
        can resolve modules living outside the built-in addons/ folder (namespace
        package style extension, same pattern as pkgutil.extend_path).
        """
        addonsModule = importlib.import_module('addons')

        for folder in self._getAddonFolders():
            if folder not in addonsModule.__path__:
                addonsModule.__path__.append(folder)
                self.logger.debug(f"Extended addon search path: {folder}")

    def loadAddon(self, addonName):
        """
        Load a single addon by name.

        Before loading, checks if the addon declares __ADDONS_REQUIRED__ and verifies
        all required dependencies are enabled. If any dependency is missing, the addon
        is not loaded and an error is logged.

        If the addon has a load() function, it will be called after dependency validation.
        Returns True if successfully loaded, False otherwise.
        """
        # Check if addon is already loaded
        if addonName in self.loadedAddons:
            self.logger.debug(f"Addon {addonName} is already loaded, skipping")
            return True

        # Check if addon already failed to load
        failedAddonNames = [name for name, _, _ in self.failedAddons]
        if addonName in failedAddonNames:
            self.logger.debug(f"Addon {addonName} previously failed to load, skipping")
            return False

        try:
            self.logger.debug(f"Loading addon: {addonName}")

            # Import the addon module
            addonModule = importlib.import_module(f'addons.{addonName}')

            # Check for __ADDONS_REQUIRED__ attribute
            requiredAddons = getattr(addonModule, '__ADDONS_REQUIRED__', None)
            if requiredAddons:
                if not isinstance(requiredAddons, (tuple, list)):
                    reqType = type(requiredAddons)
                    self.logger.warning(
                        f"Addon {addonName} has invalid __ADDONS_REQUIRED__ format "
                        f"(should be tuple/list): {reqType}"
                    )
                else:
                    # Check if all required addons are enabled and can be loaded
                    enabledAddons = self.getEnabledAddons()
                    missingDependencies = []

                    for dep in requiredAddons:
                        if dep not in enabledAddons:
                            missingDependencies.append(dep)
                        elif dep not in self.loadedAddons:
                            # Try to load the dependency first
                            self.logger.debug(f"Loading dependency {dep} for {addonName}")
                            depSuccess = self.loadAddon(dep)
                            if not depSuccess:
                                missingDependencies.append(dep)

                    if missingDependencies:
                        missing = ', '.join(missingDependencies)
                        required = ', '.join(requiredAddons)
                        errorMsg = (
                            f"Addon {addonName} requires unavailable addons: {missing}. "
                            f"Required: {required}"
                        )
                        self.logger.warning(errorMsg)
                        self.failedAddons.append((addonName, errorMsg, None))
                        return False

                    self.logger.debug(f"Addon {addonName} dependency check passed: {', '.join(requiredAddons)}")

            # Check if the addon has a load function
            loadFunction = getattr(addonModule, 'load', None)
            if loadFunction and callable(loadFunction):
                self.logger.debug(f"Calling load() function for addon: {addonName}")
                loadFunction()
            else:
                self.logger.debug(f"Addon {addonName} has no load() function, skipping initialization")

            self.loadedAddons.append(addonName)
            self.logger.info(f"Successfully loaded addon: {addonName}")
            return True

        except ImportError as e:
            self.logger.debug(f"Could not import addon {addonName}: {e}")
            self.failedAddons.append((addonName, str(e), type(e)))
            return False
        except Exception as e:
            self.logger.error(f"Error loading addon {addonName}: {e}", exc_info=True)
            self.failedAddons.append((addonName, str(e), type(e)))
            if os.getenv('RAISE_EXCEPTION') == "True":
                raise

            return False

    def loadAllAddons(self):
        """
        Load all enabled addons in the order specified in addons.__init__.addons list.
        """
        enabledAddons = self.getEnabledAddons()

        if not enabledAddons:
            return

        for addonName in enabledAddons:
            self.loadAddon(addonName)

        if self.failedAddons:
            failedNames = [name for name, _, _ in self.failedAddons]
            self.logger.debug(f"Failed to load addons: {failedNames}")

    def getLoadedAddons(self):
        """
        Get list of successfully loaded addon names.
        """
        return self.loadedAddons[:]

    def getFailedAddons(self):
        """
        Get list of tuples (addon_name, error_message, exception_class) for failed addons.
        exception_class may be None for dependency failures.
        """
        return self.failedAddons[:]

    def isAddonLoaded(self, addonName):
        """
        Check if a specific addon is loaded.
        """
        return addonName in self.loadedAddons

    def getAddonObject(self, addonName, objectName):
        """
        Get a specific object (class, function, constant, etc.) from a loaded addon using classForName.
        Returns None if addon is not loaded or object doesn't exist.
        """
        if not self.isAddonLoaded(addonName):
            self.logger.debug(f"Addon {addonName} is not loaded")
            return None

        try:
            qualifiedName = f'addons.{addonName}.{objectName}'
            return classForName(qualifiedName)
        except ImportError as e:
            self.logger.debug(f"Could not import {qualifiedName}: {e}")
            return None

    def getAddonClass(self, addonName, className):
        """
        Get a specific class from a loaded addon. Convenience method that calls getAddonObject.
        Returns None if addon is not loaded or class doesn't exist.
        """
        return self.getAddonObject(addonName, className)

    def reloadAddon(self, addonName):
        """
        Reload a specific addon. Useful for development/testing.
        """
        try:
            # Remove from loaded list if present
            if addonName in self.loadedAddons:
                self.loadedAddons.remove(addonName)

            # Remove from failed list if present
            self.failedAddons = [
                (name, error, excClass) for name, error, excClass in self.failedAddons if name != addonName
            ]

            # Reload the module
            moduleName = f'addons.{addonName}'
            if moduleName in sys.modules:
                importlib.reload(sys.modules[moduleName])

            # Load the addon again
            return self.loadAddon(addonName)

        except Exception as e:
            self.logger.error(f"Error reloading addon {addonName}: {e}", exc_info=True)
            return False

    def reset(self):
        """
        Reset the manager state. Useful for testing.
        """
        self.loadedAddons.clear()
        self.failedAddons.clear()
        self._addonsConfig = None
        self._addonsConfigPath = None
        self._addonsConfigFileFound = False


class StorageLocator(Singleton):
    """
    Simple storage location resolution for configuration and data files
    
    Environment Variables:
        FFL_STORAGE_LOCATION: Override storage location for testing and advanced users.
                             If set to an existing directory path, it will be used
                             with highest priority for both reading and writing operations.
    """

    class Location:
        CURRENT = 'current'
        HOME = 'home'
        PLATFORM = 'platform'
        SOURCE_BASE = 'source_base'

    def initialize(self, appName='fastfilelink'):
        """Initialize with application name"""
        self.appName = appName
        self._homeDir = os.path.expanduser(f'~{os.path.sep}.{appName}')
        self._platformDir = self._getPlatformDir()
        self._sourceBaseDir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        self.logger = logging.getLogger(__name__)

    def _getPlatformDir(self):
        """Get platform-specific directory"""
        system = platform.system()

        if system == 'Windows':
            appdata = os.getenv('APPDATA', os.path.expanduser('~'))
            return os.path.join(appdata, self.appName)
        elif system == 'Darwin': # macOS
            # HOME will be /home/[user]/Library/Containers/[bundle id]/Data in sandbox mode.
            return os.path.expanduser(f'~/Library/Application Support/{self.appName}')
        else: # Linux and others
            return os.path.expanduser(f'~/.config/{self.appName}')

    def _getEnvStorageLocation(self):
        """
        Get storage location from FFL_STORAGE_LOCATION environment variable
        
        Returns:
            str or None: Valid storage location path if environment variable is set 
                        and points to an existing directory, None otherwise
        """
        envStorageLocation = os.getenv('FFL_STORAGE_LOCATION')
        if envStorageLocation and os.path.exists(envStorageLocation) and os.path.isdir(envStorageLocation):
            return envStorageLocation
        return None

    def ensureStorageDir(self, prefer=None):
        """
        Ensure storage directory exists for saving config/data files

        Args:
            prefer: Preferred location (Location.HOME, Location.PLATFORM, Location.CURRENT, Location.SOURCE_BASE)
                   If None: home -> platform -> current -> source_base

        Returns:
            Path to created storage directory
        """
        # Check for FFL_STORAGE_LOCATION environment variable first
        envStorageLocation = self._getEnvStorageLocation()
        if envStorageLocation:
            # Environment variable overrides all preferences
            storageDirs = [envStorageLocation]
            self.logger.info(f'Using FFL_STORAGE_LOCATION environment override: {envStorageLocation}')
        elif prefer == self.Location.HOME:
            storageDirs = [self._homeDir, self._platformDir, os.path.abspath('.'), self._sourceBaseDir]
        elif prefer == self.Location.PLATFORM:
            storageDirs = [self._platformDir, self._homeDir, os.path.abspath('.'), self._sourceBaseDir]
        elif prefer == self.Location.CURRENT:
            storageDirs = [os.path.abspath('.'), self._homeDir, self._platformDir, self._sourceBaseDir]
        elif prefer == self.Location.SOURCE_BASE:
            storageDirs = [self._sourceBaseDir, self._homeDir, self._platformDir, os.path.abspath('.')]
        else:
            # Default: home -> platform -> current -> source_base
            storageDirs = [self._homeDir, self._platformDir, os.path.abspath('.'), self._sourceBaseDir]

        for storageDir in storageDirs:
            testFile = os.path.join(storageDir, '.write_test')
            try:
                os.makedirs(storageDir, exist_ok=True)
                # Test write permission
                with open(testFile, 'w') as f:
                    f.write('test')

                return storageDir
            except (OSError, PermissionError) as e:
                self.logger.warning(f'Unable to use {storageDir} as storage directory => {e}.')
                continue
            finally:
                if os.path.exists(testFile):
                    os.remove(testFile)

        # Fallback to current directory if all fail
        return os.path.abspath('.')

    def findStorage(self, filename, prefer=None, strict=False):
        """
        Find storage location for reading config/data files
        Default priority: current -> home -> platform -> source_base
        If prefer specified: prefer location first, then original sequence

        Args:
            filename: Name of the file to find
            prefer: Preferred location (Location.CURRENT, Location.HOME, Location.PLATFORM, Location.SOURCE_BASE)
            strict: If True and FFL_STORAGE_LOCATION is set, only that directory is
                    considered - a missing file there is "not found", never falling
                    through to the real current/home/platform/source_base directories.
                    Default False preserves the normal fallback search below.

        Returns:
            Path to the file (may not exist)
        """
        # Check for FFL_STORAGE_LOCATION environment variable first
        envStorageLocation = self._getEnvStorageLocation()
        if envStorageLocation:
            envPath = os.path.join(envStorageLocation, filename)
            if os.path.exists(envPath) or strict:
                return envPath

        # Original search sequence: current -> home -> platform -> source_base
        originalPaths = [
            os.path.abspath(filename), # Current directory
            os.path.join(self._homeDir, filename), # Home directory
            os.path.join(self._platformDir, filename), # Platform specific
            os.path.join(self._sourceBaseDir, filename) # Source base directory
        ]

        # If prefer is specified, try that location first
        if prefer:
            if prefer == self.Location.CURRENT:
                preferPath = originalPaths[0]
            elif prefer == self.Location.HOME:
                preferPath = originalPaths[1]
            elif prefer == self.Location.PLATFORM:
                preferPath = originalPaths[2]
            elif prefer == self.Location.SOURCE_BASE:
                preferPath = originalPaths[3]
            else:
                preferPath = None

            if preferPath and os.path.exists(preferPath):
                return preferPath

        # Search with original sequence
        for path in originalPaths:
            if os.path.exists(path):
                return path

        # If no file found, return the environment path if available, otherwise home directory path
        if envStorageLocation:
            return envPath

        return os.path.join(self._homeDir, filename)

    def findConfig(self, filename, prefer=None, folder=None, strict=False):
        """
        Find configuration file
        Alias for findStorage with better naming for config files

        Args:
            filename: Name of the config file to find
            prefer: Preferred location (Location.CURRENT, Location.HOME, Location.PLATFORM)
            folder: If provided, return this subdirectory next to the config file,
                    creating it if it does not exist.
            strict: See findStorage() - if True, FFL_STORAGE_LOCATION (when set)
                    is exclusive instead of merely first in the search order.

        Returns:
            Path to the config file (may not exist), or the resolved subdirectory
            path when folder is specified.
        """
        path = self.findStorage(filename, prefer=prefer, strict=strict)
        if folder is not None:
            path = os.path.join(os.path.dirname(path), folder)
            os.makedirs(path, exist_ok=True)
            
        return path


def loadEnvFile():
    """Load unset process variables from the configured ``.env`` file."""
    logger = getLogger(__name__)

    storageLocator = StorageLocator.getInstance()
    envFilePath = storageLocator.findConfig('.env')

    if not os.path.exists(envFilePath):
        return

    try:
        logger.info('Loading .env file from: %s', envFilePath)
        loadedCount = 0

        with open(envFilePath, 'r', encoding='utf-8') as envFile:
            for lineNumber, rawLine in enumerate(envFile, 1):
                line = rawLine.strip()
                
                # Skip empty lines and comments
                if not line or line.startswith('#'):
                    continue
                # Parse KEY=VALUE format
                if '=' not in line:
                    logger.warning('.env line %s: Invalid format (missing =): %s', lineNumber, line)
                    continue

                key, _separator, value = line.partition('=')
                key = key.strip()
                value = value.strip()

                if not key:
                    logger.warning('.env line %s: Empty key', lineNumber)
                    continue

                # Remove quotes if present (both single and double)
                if (value.startswith('"') and value.endswith('"')) or \
                   (value.startswith("'") and value.endswith("'")):
                    value = value[1:-1]

                # Only set if not already in environment (environment takes precedence)
                if key in os.environ:
                    logger.debug('.env: Skipped %s (already set in environment)', key)
                    continue
                    
                os.environ[key] = value
                loadedCount += 1

        logger.info('Loaded %s environment variables from .env', loadedCount)
    except Exception as e:
        logger.error('Unexpected error loading .env file: %s', e, exc_info=True)


class SecretGetter(Singleton):
    """
    Manages secrets with caching mechanism.
    Searches for secrets in environment variables first, then in .secret file using StorageLocator.
    """

    DEFAULT_SECRET_FILE = '.secret'

    def initialize(self, secretFileName=DEFAULT_SECRET_FILE):
        """Initialize SecretGetter with secret file name"""
        self.secretFileName = secretFileName
        self._cache = {}
        self._secretData = None

    def getPath(self):
        storageLocator = StorageLocator.getInstance()
        return storageLocator.findStorage(self.secretFileName)

    def _loadSecretFile(self):
        """Load secret file using StorageLocator"""
        logger = logging.getLogger(__name__)

        if self._secretData is not None:
            return

        secretPath = self.getPath()

        if not os.path.exists(secretPath):
            self._secretData = {}
            return

        try:
            self._secretData = json.loads(Path(secretPath).read_text())
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"Failed to load secret file {secretPath}: {e}")
            self._secretData = {}

        logger.info(f"Loaded secret file {secretPath}")

    def get(self, key: str):
        """
        Get secret value by key with caching.

        Args:
            key: Secret key to retrieve

        Returns:
            str or None: Secret value if found, None otherwise
        """
        # Check cache first
        if self._cache.get(key):
            return self._cache[key]

        # Check environment variable
        value = os.getenv(key)
        if value:
            self._cache[key] = value
            return value

        # Load secret file if not loaded yet
        self._loadSecretFile()

        # Get value from secret file
        value = self._secretData.get(key)
        if value:
            self._cache[key] = value

        return value

    def add(self, key: str, value: str):
        """
        Add or update a secret in the .secret file.

        Args:
            key: Secret key
            value: Secret value
        """
        # Load existing secrets
        self._loadSecretFile()

        # Update in memory
        self._secretData[key] = value
        self._cache[key] = value

        # Write to file
        secretPath = self.getPath()

        # Ensure parent directory exists
        secretDir = os.path.dirname(secretPath)
        if secretDir and not os.path.exists(secretDir):
            os.makedirs(secretDir, exist_ok=True)

        # Write JSON file
        with open(secretPath, 'w') as f:
            json.dump(self._secretData, f, indent=2)

    def remove(self, key: str):
        """
        Remove a secret from the .secret file.
        Note: This only removes the key from the JSON, never deletes the file itself.

        Args:
            key: Secret key to remove
        """
        # Load existing secrets
        self._loadSecretFile()

        # Remove from memory
        if key in self._secretData:
            del self._secretData[key]
        if key in self._cache:
            del self._cache[key]

        # Write to file (always keep the file, even if empty)
        secretPath = self.getPath()

        if os.path.exists(secretPath):
            # Write remaining secrets (or empty dict if no secrets left)
            with open(secretPath, 'w') as f:
                json.dump(self._secretData, f, indent=2)


class UIDGenerator:
    """Generate UIDs for file sharing links, with support for custom aliases"""

    UID_LEN = 8

    def generate(self):
        """
        Generate a UID for sharing link
                    
        Returns:
            str: Generated UID or the alias if provided
        """
        # Generate 8-character random string using letters and numbers
        alphabet = string.ascii_letters + string.digits
        return ''.join(secrets.choice(alphabet) for _ in range(self.UID_LEN))


class Throttler:
    """
    Simple throttler for rate-limiting operations like progress events.

    Usage:
        throttler = Throttler(interval=1.0)
        for chunk in data:
            if throttler.shouldTrigger():
                # Execute throttled operation
                sendProgressEvent()
    """

    def __init__(self, interval=1.0):
        """
        Args:
            interval: Minimum seconds between triggers (default: 1.0)
        """
        self.interval = interval
        self.lastTriggerTime = 0

    def shouldTrigger(self):
        """
        Check if enough time has passed since last trigger.
        Automatically updates the last trigger time if True.

        Returns:
            bool: True if operation should proceed, False if throttled
        """
        currentTime = time.time()
        if currentTime - self.lastTriggerTime >= self.interval:
            self.lastTriggerTime = currentTime
            return True
        return False

    def reset(self):
        """Reset the throttler to allow immediate trigger."""
        self.lastTriggerTime = 0


# Event pattern: RESTful + /[action] (create, update, get, delete, others...)
class FFLEvent:
    all = Event('*')

    # CLI argument events (internal use)
    cliArgumentsGlobalOptionsRegister = Event('/cli/arguments/global/options/create')
    cliArgumentsGlobalOptionsStore = Event('/cli/arguments/global/options/get')
    cliArgumentsCommandsRegister = Event('/cli/arguments/commands/create')
    cliArgumentsSharesActionsRegister = Event('/cli/arguments/shares/actions/create')
    cliArgumentsShareOptionsRegister = Event('/cli/arguments/share/options/create')
    cliArgumentsStore = Event('/cli/arguments/get')

    # Source construction hook. Addons may provide a non-file SourceReader
    # (for example a live producer) through readerPolicy['reader'].
    sourceReaderCreate = Event('/source/reader/create')

    # Application lifecycle events
    applicationStarted = Event('/application/start')
    shareCreated = Event('/share/create')
    shareStarted = Event('/share/start')
    shareAvailable = Event('/share/available')
    shareLinkCreate = Event('/share/link/create')
    shareCompleted = Event('/share/complete')
    shareStopped = Event('/share/stop')
    shareFailed = Event('/share/fail')
    applicationShutdown = Event('/application/shutdown')
    applicationInterrupted = Event('/application/interrupt')

    # Tunnel events
    tunnelStarting = Event('/tunnel/start')
    tunnelCreated = Event('/tunnel/create')
    tunnelFailed = Event('/tunnel/fail')
    tunnelFallback = Event('/tunnel/fallback')

    # Server lifecycle events
    serverStarting = Event('/server/create')  # fires in createServer() (FFL.py mode); hook compat
    serverEndpointsRegister = Event('/server/endpoints/create')
    daemonEndpointsRegister = Event('/daemon/endpoints/create')
    daemonStopped = Event('/daemon/stop')
    serverShutdown = Event('/server/shutdown')

    # Session lifecycle events
    sessionStarted = Event('/session/create') # fires per session added
    sessionRemoved = Event('/session/delete') # fires per session removed
    sessionTimeout = Event('/session/timeout')

    # Backward-compat aliases
    serverTimeout = sessionTimeout

    # HTTP download events: fired only by the HTTP download handler (bases/Server.py).
    # WebRTC and direct P2P transfers have their own sets below; subscribe to the
    # integrated transfer* set to observe all three.
    downloadStarted = Event('/download/create')
    downloadProgress = Event('/download/progress')
    downloadCompleted = Event('/download/complete')
    downloadFailed = Event('/download/fail')
    maxDownloadsReached = Event('/download/limit/reach')
    receiptCreated = Event('/receipt/create')

    # Link preview / unfurl bot served metadata only (no download counted)
    previewServed = Event('/preview/serve')

    # WebRTC events
    webrtcOfferReceived = Event('/webrtc/offer/create')
    webrtcConnecting = Event('/webrtc/connect')
    webrtcConnected = Event('/webrtc/connect/complete')
    webrtcTransferStarted = Event('/webrtc/transfer/create')
    webrtcTransferProgress = Event('/webrtc/transfer/progress')
    webrtcTransferCompleted = Event('/webrtc/transfer/complete')
    webrtcFailed = Event('/webrtc/fail')
    webrtcDisconnected = Event('/webrtc/disconnect')

    # Direct P2P transfer events (TCP/QUIC, bases/P2P.py)
    p2pTransferStarted = Event('/p2p/transfer/create')
    p2pTransferProgress = Event('/p2p/transfer/progress')
    p2pTransferCompleted = Event('/p2p/transfer/complete')
    p2pTransferFailed = Event('/p2p/transfer/fail')

    # Integrated transfer events: each re-triggers its HTTP, WebRTC and P2P
    # source events with downloadId (WebRTC's peerId) and clientInfo always
    # present. Subscribe here instead of to the three sets; never trigger directly.
    class TransferEventPayload:
        """Normalizes HTTP, WebRTC and P2P transfer payloads for the integrated transfer events."""

        @staticmethod
        def normalize(eventData):
            normalized = dict(eventData)
            if 'downloadId' not in normalized and 'peerId' in normalized:
                normalized['downloadId'] = normalized['peerId']

            normalized.setdefault('clientInfo', {})
            return normalized

    transferStarted = Event(
        '/transfer/create',
        sources=(downloadStarted, webrtcTransferStarted, p2pTransferStarted),
        normalize=TransferEventPayload.normalize,
    )
    transferProgress = Event(
        '/transfer/progress',
        sources=(downloadProgress, webrtcTransferProgress, p2pTransferProgress),
        normalize=TransferEventPayload.normalize,
    )
    transferCompleted = Event(
        '/transfer/complete',
        sources=(downloadCompleted, webrtcTransferCompleted, p2pTransferCompleted),
        normalize=TransferEventPayload.normalize,
    )
    transferFailed = Event(
        '/transfer/fail',
        sources=(downloadFailed, webrtcFailed, p2pTransferFailed),
        normalize=TransferEventPayload.normalize,
    )

    # E2EE events
    e2eeKeyGenerated = Event('/e2ee/key/create')
    e2eeInitialized = Event('/e2ee/create')
    e2eeEncryptionStarted = Event('/e2ee/encryption/create')
    e2eeDecryptionStarted = Event('/e2ee/decryption/create')

    # Authentication events
    authRequired = Event('/auth/require')
    authSuccess = Event('/auth/success')
    authFailed = Event('/auth/fail')

    # Error events
    errorOccurred = Event('/error/occur')


eventService = EventService.getInstance()

# Register all FFLEvent events dynamically
eventService.registerEventClass(FFLEvent, excludeNames={'all'})
