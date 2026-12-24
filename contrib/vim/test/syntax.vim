" Checks what the syntax makes of a configuration. Run from the repository root:
"
"   vim -N -u NONE -i NONE -es -S contrib/vim/test/syntax.vim
"
" It prints every deviation and exits with status 1 if there is one.

set encoding=utf-8 background=dark nomodeline noswapfile
let &runtimepath = expand('<sfile>:p:h:h') . ',' . &runtimepath
filetype plugin on
syntax on

let s:failures = []

function! s:GroupAt(line, column) abort
  return substitute(synIDattr(synID(a:line, a:column, 1), 'name'), '^switchpost', '', '')
endfunction

" [text of the line, needle in it, group the first character of the needle has]
let s:checks = [
      \ ['core.postmaster: "postmaster@example.org"', 'core', 'Core'],
      \ ['core.postmaster: "postmaster@example.org"', '.post', 'Dot_core'],
      \ ['core.postmaster: "postmaster@example.org"', 'postmaster:', 'Field_core'],
      \ ['core.postmaster: "postmaster@example.org"', 'postmaster@', 'MailText'],
      \ ['core.postmastr: "postmaster@example.org"', 'postmastr', 'Unknown'],
      \ ['core.drain_timeout: "5m" # comment', '5', 'DurationText'],
      \ ['core.drain_timeout: "5m" # comment', 'm" ', 'Unit'],
      \ ['core.drain_timeout: "5m" # comment', '#', 'Comment'],
      \ ['core.instances: {mx: {smtpd.port: 25}}', 'mx', 'FlowKey'],
      \ ['core.instances: {mx: {smtpd.port: 25}}', '25', 'NumberFlow'],
      \ ['  public-mx:', 'public', 'Name'],
      \ ['  "smtp.customer.example":', '"smtp', 'Name'],
      \ ['  - smtpd.id: "a # b"', 'smtpd', 'Inbound'],
      \ ['  - smtpd.id: "a # b"', '# b', 'Text'],
      \ ['  - smtpd.id: a#b', '#b', 'Plain'],
      \ ['smtpd.tls_mode: starttls_required', 'starttls', 'Word'],
      \ ['smtpd.action: reject', 'reject', 'Refuse'],
      \ ['smtpd.action: permit # why', 'permit', 'Permit'],
      \ ['smtpd.on_error: defer', 'defer', 'Defer'],
      \ ['smtpd.text: reject this', 'reject', 'Plain'],
      \ ['smtpd.sender_is_null: true', 'true', 'True'],
      \ ['smtpd.sender_is_null: false', 'false', 'False'],
      \ ['routing.relayhost_ref: null', 'null', 'RefNull'],
      \ ['smtpd.route_ref: relay', 'relay', 'Ref'],
      \ ['smtpd.route_ref: "relay"', 'relay"', 'RefText'],
      \ ['smtpd.listener_in_ref: [public-mx, smtp]', 'smtp]', 'Ref'],
      \ ['smtpd.client_ip_in_ref: "@network.lan"', '@net', 'SetMark'],
      \ ['smtpd.client_ip_in_ref: "@network.lan"', 'lan', 'RefText'],
      \ ['smtp.outbound_hooks: [audit]', 'audit', 'Ref'],
      \ ['smtpd.addresses: ["192.0.2.25", "2001:db8::25"]', '192', 'AddressText'],
      \ ['smtpd.addresses: ["192.0.2.25", "2001:db8::25"]', '2001', 'AddressText'],
      \ ['smtpd.peer_ip_in: ["2001:db8:42::/48"]', '/48', 'Prefix'],
      \ ['tlsrpt.listen: "[2001:db8::25]:9443"', '[2001', 'AddressText'],
      \ ['tlsrpt.listen: "[2001:db8::25]:9443"', ':9443', 'Port'],
      \ ['smtp.next_hop: "relay.example.org:25"', 'relay', 'HostText'],
      \ ['smtp.next_hop: "relay.example.org:25"', ':25', 'Port'],
      \ ['smtp.next_hop: "unix:/run/lmtp.sock"', 'unix', 'PathText'],
      \ ['otel.endpoint: "https://collector.example.net:4318/v1"', 'https', 'UrlText'],
      \ ['tls.chain: "${file:/etc/tls/chain.pem}"', '${', 'SecretMark'],
      \ ['tls.chain: "${file:/etc/tls/chain.pem}"', '/etc', 'Secret'],
      \ ['smtpd.text: "Reference {session_id}"', '{', 'Placeholder'],
      \ ['smtpd.reply_key: "connect.unknown_client"', 'connect', 'WordText'],
      \ ['lookup.values: ["REJECT no mail to $1"]', 'REJECT', 'RefuseText'],
      \ ['lookup.values: ["REJECT no mail to $1"]', '$1', 'Placeholder'],
      \ ['lookup.pattern: ''^(?i)a[^b]+\.c|d$''', '^', 'RegexAnchor'],
      \ ['lookup.pattern: ''^(?i)a[^b]+\.c|d$''', '(?i)', 'RegexFlags'],
      \ ['lookup.pattern: ''^(?i)a[^b]+\.c|d$''', '[^b', 'RegexClass'],
      \ ['lookup.pattern: ''^(?i)a[^b]+\.c|d$''', '+', 'RegexRepeat'],
      \ ['lookup.pattern: ''^(?i)a[^b]+\.c|d$''', '\.', 'RegexEscape'],
      \ ['lookup.pattern: ''^(?i)a[^b]+\.c|d$''', '|', 'RegexOr'],
      \ ['smtp.temporary_replies: ["^data 5\\.5"]', '\\', 'RegexEscape'],
      \ ['# 07 | Public MX', '07', 'Title'],
      \ ['#   smtp.auth:', 'smtp', 'NoteKey'],
      \ ['smtpd.limits: *shared', '*', 'Refused'],
      \ ]

enew
setfiletype yaml.switchpost
call setline(1, map(copy(s:checks), 'v:val[0]'))
syntax sync fromstart

for s:index in range(len(s:checks))
  let [s:text, s:needle, s:want] = s:checks[s:index]
  let s:got = s:GroupAt(s:index + 1, stridx(s:text, s:needle) + 1)

  if s:got !=# s:want
    call add(s:failures, printf('%s: %s is %s, want %s', s:text, s:needle, s:got, s:want))
  endif
endfor

" Several lines: the nested spelling, references as a block list, a block of text.
let s:block = [
      \ ['smtpd:', 'smtpd', 'Inbound'],
      \ ['  listeners:', 'listeners', 'BareInbound'],
      \ ['    test:', 'test', 'Name'],
      \ ['      smtpd.port: 25', 'port', 'Field_smtpd'],
      \ ['  inbound_domains:', 'inbound', 'BareInbound'],
      \ ['    - smtpd.domain: "example.org"', 'domain', 'Field_smtpd'],
      \ ['      smtpd.route_ref: relay', 'relay', 'Ref'],
      \ ['listeners:', 'listeners', 'Name'],
      \ ['smtpd.rate_limits_ref:', 'rate', 'Field_smtpd'],
      \ ['  - submission', 'submission', 'RefListed'],
      \ ['  - by-client # comment', 'by', 'RefListed'],
      \ ['smtpd.action: reject', 'action', 'Field_smtpd'],
      \ ['dsn.body: |-', '|', 'Bracket'],
      \ ['  smtpd.port: {recipient}', 'smtpd', 'BlockText'],
      \ ['  smtpd.port: {recipient}', '{', 'Placeholder'],
      \ ['dsn.after: "4h"', 'dsn', 'Route'],
      \ ]

%delete _
call setline(1, map(copy(s:block), 'v:val[0]'))
syntax sync fromstart

for s:index in range(len(s:block))
  let [s:text, s:needle, s:want] = s:block[s:index]
  let s:got = s:GroupAt(s:index + 1, stridx(s:text, s:needle) + 1)

  if s:got !=# s:want
    call add(s:failures, printf('block line %d, %s: %s is %s, want %s', s:index + 1, s:text, s:needle, s:got, s:want))
  endif
endfor

" A module new to the format needs its place among the colors.
for s:module in keys(g:switchpost#schema#fields)
  if !hlexists('switchpostDot_' . s:module)
    call add(s:failures, 'module ' . s:module . ' has no color in syntax/switchpost.vim')
  endif
endfor

" The master example is found by its content and has no unknown field in it.
let s:root = expand('<sfile>:p:h:h:h:h')

for s:file in ['docs/switchpost.full.yaml', 'contrib/image/example/switchpost.yaml',
      \ 'internal/config/testdata/valid.yaml', 'internal/config/testdata/valid-nested.yaml']
  execute 'edit! ' . fnameescape(s:root . '/' . s:file)

  if &filetype !=# 'yaml.switchpost'
    call add(s:failures, s:file . ': filetype ' . &filetype)
  endif

  for s:line in range(1, line('$'))
    let s:column = match(getline(s:line), '\S') + 1

    while s:column > 0 && s:column <= col([s:line, '$']) - 1
      let s:got = s:GroupAt(s:line, s:column)

      if s:got =~# '^\%(Unknown\|Refused\|\)$' && getline(s:line)[s:column - 1] !~# '\s'
        call add(s:failures, printf('%s:%d:%d: group %s: %s', s:file, s:line, s:column, s:got, getline(s:line)))
        break
      endif

      let s:column += 1
    endwhile
  endfor
endfor

" Other YAML keeps its own syntax.
for s:file in ['.github/workflows/guardrails.yaml', 'docs/api/admin-v1.yaml']
  execute 'edit! ' . fnameescape(s:root . '/' . s:file)

  if &filetype !=# 'yaml'
    call add(s:failures, s:file . ': filetype ' . &filetype)
  endif
endfor

if !empty(s:failures)
  verbose echo join(s:failures, "\n") . "\n"
  cquit
endif

qall!
