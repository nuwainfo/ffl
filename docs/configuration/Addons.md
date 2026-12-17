# Addon configuration

External Python addons extend the FFL engine through its addon and event system, including reader creation hooks.

## Enable external addons

Configure `extra_addons` and optional `addon_folders` in `~/.fastfilelink/addons.json`. The adjacent `addons/` directory is also searched. External addons must be explicitly enabled by name.

```json
{
  "extra_addons": ["MyCustomAddon"],
  "addon_folders": ["/path/to/custom/addons"]
}
```

Only load code you trust, and use dependencies compatible with your build.

## Disable addons

List the addon names in the `disabled` array. For example, to disable the API addon:

```json
{
  "disabled": ["API"]
}
```

Addons that depend on API will also be unavailable. See [Open Source & Contributing](../../README.md#open-source--contributing) for build and licensing details.
