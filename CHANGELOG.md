# Changes

## Next release

**Before you update**

- `smtpd.greeting` in `smtpd.timeouts` is gone. It never had an effect. Delete the line where it is set; a configuration that still has it is refused as an unknown field. `smtpd.stage` bounds the checks before the greeting, `smtpd.command` the wait for each command, the first one included.

**Changes**

- The release archives contain a manual page for every program and for the configuration file, switchpost.yaml(5).
- The manual pages explain every setting, and what each program does, how it is protected, which signals it takes and how it behaves on errors. The configuration reference has the same explanations.
