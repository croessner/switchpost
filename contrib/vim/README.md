# Vim syntax for SwitchPost configurations

Colors a SwitchPost configuration by what its parts mean. It needs Vim 8.2 or newer, or Neovim.

## Installation

Vim loads a package by itself. From the repository root:

```sh
mkdir -p ~/.vim/pack/switchpost/start
cp -R contrib/vim ~/.vim/pack/switchpost/start/switchpost
```

For Neovim use `~/.local/share/nvim/site/pack/switchpost/start` instead.

Vim recognizes a configuration by its name (`switchpost.yaml`, `switchpost.*.yaml`), its place (`/etc/switchpost/`) or its content. For any other file, such as an overlay with a few keys, use `:set filetype=yaml.switchpost` or end the file with `# vim: ft=yaml.switchpost`. Other YAML files keep their usual syntax.

## What the colors say

- **Modules.** The prefix of a key has the color of its group: `core` and `admin`; `smtpd` and `jmap`; the filters; the routes; the stores; the lookups; TLS and identity; logs and metrics. The field behind it is neutral.
- **Names and references.** A name you chose is bold where it is defined and underlined in the same color where a `_ref` field or a condition set uses it.
- **Decisions.** What permits, refuses or defers a message is green, red or orange, in rules and in access maps.
- **Values.** Fixed values of the format, numbers, durations with their unit, IP addresses with prefix and port, host names, mail addresses, paths, URLs and `${file:...}` each have a color of their own.
- **Regular expressions.** Groups, classes, repetitions, anchors and escapes stand out from the literal text.
- **Mistakes.** In the spelling `module.field`, a field the module does not have is red and underlined; in the nested spelling it looks like a name. Red as well is YAML that SwitchPost refuses, such as an anchor or a tab as indentation. `switchpost-receive config check` stays the actual check.

## Settings

The colors suit dark and light backgrounds and need 256 colors or `termguicolors`. In a terminal with fewer colors, or with this line in your `vimrc`, they come from your color scheme:

```vim
let g:switchpost_colors = 'theme'
```

To change a single one, set its group after your color scheme. The groups are listed in `autoload/switchpost/colors.vim`:

```vim
highlight switchpostName guifg=#ff8800 ctermfg=208 gui=bold cterm=bold
```

## Maintenance

`autoload/switchpost/schema.vim` holds the fields and fixed values of the format. `make generate-config-reference` writes it from the configuration schema, and the tests of `internal/config` compare it. After a change to the syntax, run its own test:

```sh
vim -N -u NONE -i NONE -es -S contrib/vim/test/syntax.vim
```
