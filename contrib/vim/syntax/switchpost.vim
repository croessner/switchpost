" Vim syntax file
" Language:    SwitchPost configuration (YAML)
" Maintainer:  The SwitchPost project
" License:     GPL-3.0-only
"
" The field names and fixed values come from autoload/switchpost/schema.vim, which is
" generated from the configuration schema. README.md describes colors and options.

if exists('b:current_syntax') && b:current_syntax !=# 'yaml'
  finish
endif

" The filetype yaml.switchpost loads the general YAML syntax first. This one replaces it.
syntax clear
syntax case match
syntax iskeyword @,48-57,_

let s:cpo_save = &cpo
set cpo&vim

" Modules that belong together share a color.
let s:families = {
      \ 'Core':    ['core', 'admin'],
      \ 'Inbound': ['smtpd', 'jmap'],
      \ 'Filter':  ['milter', 'hooks', 'policy', 'lua'],
      \ 'Route':   ['routing', 'smtp', 'grpc', 'forwarding', 'dsn', 'tlsrpt'],
      \ 'Store':   ['queue', 'cleanup', 'postgresql', 'redis'],
      \ 'Lookup':  ['lookup', 'ldap', 'mysql', 'dns', 'canonical', 'bcc'],
      \ 'Trust':   ['tls', 'nauthilus', 'dkim2'],
      \ 'Observe': ['logging', 'metrics', 'prometheus', 'otel'],
      \ }

" Fields that name something defined elsewhere, beside those with the suffix _ref.
let s:references = ['smtp.outbound_hooks', 'grpc.destination_instance', 'grpc.source_instances',
      \ 'admin.instances', 'tlsrpt.sources']

" Fields that take a regular expression in RE2 syntax.
let s:patterns = ['lookup.pattern', 'smtpd.pattern', 'smtpd.unless_pattern', 'smtp.temporary_replies']

" What decides about a message, in the three directions a decision can take.
let s:verdicts = {
      \ 'Permit': ['permit', 'accept', 'pass', 'OK', 'DUNNO', 'PERMIT'],
      \ 'Refuse': ['reject', 'deny', 'discard', 'disconnect', 'fail', 'permanent', 'REJECT', 'DISCARD'],
      \ 'Defer':  ['defer', 'tempfail', 'temporary', 'hold', 'softfail', 'unavailable', 'DEFER',
      \            'DEFER_IF_PERMIT', 'DEFER_IF_REJECT', 'HOLD'],
      \ }

" Stages of Lua bindings. The schema checks them outside its lists of fixed values.
let s:stages = ['inbound.connect', 'inbound.helo', 'inbound.mail_from', 'inbound.relay', 'inbound.rcpt',
      \ 'inbound.before_data', 'inbound.end_of_headers', 'inbound.body_chunk', 'inbound.end_of_message',
      \ 'cleanup.before_queue', 'routing.per_service', 'queue.classify', 'queue.pace', 'queue.retry',
      \ 'outbound.route', 'outbound.capabilities', 'outbound.transmit', 'config.check', 'ops.explain']

" A key ends at a colon with a blank or the end of the line behind it.
let s:colon = '\ze\s*:\%(\s\|$\)'
" A value ends before a comment or the end of the line, in [ ] and { } also before the next one.
let s:end = '\ze\s*\%(\s#.*\)\=$'
let s:flow_end = '\ze\s*\%([],}]\|\s#\|$\)'

function! s:Alternatives(names) abort
  return '\%(' . join(map(copy(a:names), 'escape(v:val, ''\.*[]^$~/'')'), '\|') . '\)'
endfunction

" A key may start a line or follow the dash of a list item, where Dash leads to it.
function! s:Key(group, pattern, next) abort
  execute 'syntax match ' . a:group . ' /^\s*\zs' . a:pattern . '/ nextgroup=' . a:next
  execute 'syntax match ' . a:group . ' /' . a:pattern . '/ contained nextgroup=' . a:next
  execute 'syntax cluster switchpostKey add=' . a:group
endfunction

" A value of its own: unquoted in block or flow style, or the whole content of a string.
function! s:Value(group, pattern, ...) abort
  let l:contains = a:0 ? ' contains=' . a:1 : ''

  execute 'syntax match ' . a:group . ' /' . a:pattern . s:end . '/' . l:contains
  execute 'syntax match ' . a:group . 'Flow /' . a:pattern . s:flow_end . '/ contained' . l:contains
  execute 'syntax match ' . a:group . 'Text /' . matchstr(a:pattern, '^\\%#=1') . '\%(["'']\)\@1<='
        \ . substitute(a:pattern, '^\\%#=1', '', '') . '\ze["'']/ contained' . l:contains
  execute 'highlight default link ' . a:group . 'Flow ' . a:group
  execute 'highlight default link ' . a:group . 'Text ' . a:group
  execute 'syntax cluster switchpostBlock add=' . a:group
  execute 'syntax cluster switchpostFlow add=' . a:group . 'Flow'
  execute 'syntax cluster switchpostText add=' . a:group . 'Text'
endfunction

" ---- Plain values and strings ----------------------------------------------------------

" First, since a later match wins over an earlier one: a key also looks like a plain value.

syntax cluster switchpostFlow contains=switchpostList,switchpostMapping,switchpostText,switchpostPlainFlow,
      \switchpostComma,switchpostFlowKey,switchpostFlowModule,switchpostComment

execute 'syntax match switchpostPlain /[^ \t#,[\]{}"''|>&*!%@`].\{-}' . s:end . '/'
execute 'syntax match switchpostPlainFlow /[^ \t#,[\]{}"''][^],}[{]\{-}' . s:flow_end . '/ contained'
syntax match switchpostComma /,/ contained
syntax match switchpostFlowKey /[^ \t#,[\]{}"':]\+\ze\s*:\%(\s\|$\)/ contained nextgroup=switchpostColon
syntax match switchpostFlowModule /\l[a-z0-9]*\ze\.\w\+\s*:\%(\s\|$\)/ contained nextgroup=switchpostFlowDot
syntax match switchpostFlowDot /\./ contained nextgroup=switchpostFlowField
syntax match switchpostFlowField /\w\+/ contained nextgroup=switchpostColon
syntax region switchpostList matchgroup=switchpostBracket start=/\[/ end=/\]/ contains=@switchpostFlow
syntax region switchpostMapping matchgroup=switchpostBracket start=/{/ end=/}/ contains=@switchpostFlow

syntax region switchpostText matchgroup=switchpostQuote start=/"/ skip=/\\./ end=/"/
      \ contains=@switchpostText,@switchpostInsert,switchpostEscape
syntax region switchpostText matchgroup=switchpostQuote start=/'/ skip=/''/ end=/'/
      \ contains=@switchpostText,@switchpostInsert
syntax region switchpostBlockText matchgroup=switchpostBracket start=/[|>][-+0-9]\{,2}\s*\%(\s#.*\)\=\n\z(\s\+\)/
      \ end=/^\%(\z1\|\s*$\)\@!/me=s-1 contains=@switchpostInsert

syntax match switchpostEscape /\\\%(x\x\{2}\|u\x\{4}\|U\x\{8}\|.\)/ contained

" What SwitchPost fills in: file content, placeholders and submatches.
syntax cluster switchpostInsert contains=switchpostSecret,switchpostPlaceholder
syntax match switchpostPlaceholder /{\h\w*}\|\$\d\+\|\$\?{\w\+}/ contained
syntax region switchpostSecret matchgroup=switchpostSecretMark start=/\${file:/ end=/}/ contained oneline

" ---- Structure -------------------------------------------------------------------------

syntax match switchpostDocument /^\%(---\|\.\.\.\)\ze\%(\s\|$\)/
syntax match switchpostDash /^\s*\zs-\ze\%(\s\|$\)/ nextgroup=@switchpostKey,switchpostDashNext skipwhite
syntax match switchpostDashNext /-\ze\s/ contained nextgroup=@switchpostKey,switchpostDashNext skipwhite
syntax match switchpostColon /\s*:/ contained
syntax match switchpostRefColon /\s*:/ contained skipwhite
      \ nextgroup=switchpostRef,switchpostRefText,switchpostRefFlow,switchpostRefNull
syntax match switchpostRefColon /\s*:\ze\s*\%(#.*\)\=$/ contained skipwhite skipnl nextgroup=switchpostRefItem
syntax match switchpostPatternColon /\s*:/ contained skipwhite nextgroup=switchpostPattern,switchpostPatternFlow
syntax match switchpostPatternColon /\s*:\ze\s*\%(#.*\)\=$/ contained skipwhite skipnl nextgroup=switchpostPatternItem

syntax cluster switchpostBlock contains=switchpostDocument,switchpostDash,switchpostText,switchpostList,
      \switchpostMapping,switchpostPlain,switchpostBlockText,switchpostComment,switchpostRefused,@switchpostKey

" Names the operator chose: every key that is no field of a module.
call s:Key('switchpostName', '[^ \t#"''[\]{},|>&*!%@`-][^:#]\{-}' . s:colon, 'switchpostColon')
call s:Key('switchpostName', '"\%([^"\\]\|\\.\)*"' . s:colon, 'switchpostColon')
call s:Key('switchpostName', '''\%([^'']\|''''\)*''' . s:colon, 'switchpostColon')

" ---- Fields: module.field --------------------------------------------------------------

function! s:Fields() abort
  for [l:family, l:modules] in items(s:families)
    let l:group = 'switchpost' . l:family
    let l:alternatives = s:Alternatives(l:modules)
    let l:dots = map(copy(l:modules), '"switchpostDot_" . v:val')

    call s:Key(l:group, l:alternatives . '\ze\.\w\+\s*:\%(\s\|$\)', join(l:dots, ','))

    let l:nested = {'switchpostColon': [], 'switchpostRefColon': [], 'switchpostPatternColon': []}

    for l:module in l:modules
      let l:known = 'switchpostField_' . l:module

      execute 'syntax match switchpostDot_' . l:module . ' /\%(' . l:module . '\)\@' . len(l:module) . '<=\./ contained'
            \ . ' nextgroup=' . l:known . ',switchpostUnknown'
      execute 'highlight default link switchpostDot_' . l:module . ' switchpostDot'
      execute 'highlight default link ' . l:known . ' switchpostField'

      for l:field in g:switchpost#schema#fields[l:module]
        let l:key = l:module . '.' . l:field
        let l:colon = index(s:patterns, l:key) >= 0 ? 'switchpostPatternColon'
              \ : l:field =~# '_ref$' || index(s:references, l:key) >= 0 ? 'switchpostRefColon'
              \ : 'switchpostColon'

        execute 'syntax keyword ' . l:known . ' contained ' . l:field . ' nextgroup=' . l:colon
        call add(l:nested[l:colon], l:field)
      endfor
    endfor

    " The nested spelling: a module alone on its line, its fields without prefix below it.
    execute 'syntax region switchpostNested' . l:family . ' transparent matchgroup=' . l:group
          \ . ' start=/^\z(\s*\)\%(-\s\+\)*' . l:alternatives . '\ze\s*:\s*\%(#.*\)\=$/'
          \ . ' end=/^\%(\z1\s\|\s*\%(#.*\)\=$\)\@!/me=s-1'
          \ . ' contains=@switchpostBlock,switchpostBare' . l:family . ',switchpostNestedColon'
    execute 'syntax cluster switchpostBlock add=switchpostNested' . l:family

    for [l:colon, l:names] in items(l:nested)
      if !empty(l:names)
        let l:bare = s:Alternatives(l:names) . s:colon
        execute 'syntax match switchpostBare' . l:family . ' /\%(^\s*\%(-\s\+\)*\)\@<=' . l:bare . '/ contained nextgroup=' . l:colon
      endif
    endfor

    execute 'highlight default link switchpostBare' . l:family . ' switchpostField'
  endfor
endfunction

" ---- Typed values. --------------------------------------------------------------------

let s:host = '\%([A-Za-z0-9_-]\+\.\)\+\a[A-Za-z0-9-]*[A-Za-z0-9]'
let s:port = '\%(:\d\{1,5}\)\='
let s:ipv4 = '\d\{1,3}\%(\.\d\{1,3}\)\{3}'
let s:ipv6 = '\x\{0,4}\%(:\x\{0,4}\)\{2,7}\%(' . s:ipv4 . '\)\='

syntax match switchpostPort /:\d\{1,5}\ze\%(["'],\=\|\s\|[],}]\|$\)/ contained
syntax match switchpostPrefix /\/\d\{1,3}/ contained
syntax match switchpostUnit /\d\@1<=\%(ns\|us\|ms\|[smh]\)/ contained

call s:Value('switchpostHost', '[.*]\{,2}' . s:host . s:port, 'switchpostPort')
call s:Value('switchpostHost', '[A-Za-z][A-Za-z0-9_-]*:\d\{1,5}', 'switchpostPort')
call s:Value('switchpostMail', '[^ \t@"'',[\]{}]\+@\%(\[[^]]*\]\|[A-Za-z0-9.*-]*\)')
call s:Value('switchpostPath', '\%(unix:\)\=\/[^ \t"'',[\]{}]*')
call s:Value('switchpostPath', '[A-Za-z0-9_][A-Za-z0-9_.\/-]*\.\%(lua\|yaml\|yml\|pem\|crt\|key\|sock\|cdb\|lmdb\|db\)')
call s:Value('switchpostUrl', '\a[a-z0-9+.-]*:\/\/[^ \t"'',[\]{}]\+')
call s:Value('switchpostDigest', '\x\{32,}')
call s:Value('switchpostAddress', s:ipv4 . '\%(\/\d\{1,2}\|:\d\{1,5}\)\=', 'switchpostPrefix,switchpostPort')
call s:Value('switchpostAddress', s:ipv6 . '\%(\/\d\{1,3}\)\=', 'switchpostPrefix')
call s:Value('switchpostAddress', '\[' . s:ipv6 . '\]' . s:port, 'switchpostPort')
call s:Value('switchpostNumber', '[-+]\=\d\+\%(\.\d\+\)\=')
call s:Value('switchpostDuration', '\%(\d\+\%(\.\d\+\)\=\%(ns\|us\|ms\|[smh]\)\)\+', 'switchpostUnit')
" The automatic choice of the regexp engine is three times slower for this long list.
call s:Value('switchpostWord', '\%#=1' . s:Alternatives(g:switchpost#schema#words + s:stages))

for [s:direction, s:names] in items(s:verdicts)
  call s:Value('switchpost' . s:direction, s:Alternatives(s:names))
endfor

" The action of an access map, with its reply behind it.
syntax match switchpostRefuseText /\%(["']\)\@1<=\%(REJECT\|DISCARD\|5\d\d\)\ze\s/ contained
syntax match switchpostDeferText /\%(["']\)\@1<=\%(DEFER\%(_IF_\u\+\)\=\|HOLD\|4\d\d\)\ze\s/ contained
syntax match switchpostPermitText /\%(["']\)\@1<=\%(OK\|DUNNO\|PERMIT\)\ze\s/ contained
syntax match switchpostWordText /\%(["']\)\@1<=\%(INFO\|WARN\|PREPEND\|REDIRECT\|BCC\|FILTER\)\ze\s/ contained

" These stand without quotes only: in a string they are text.
for [s:group, s:pattern] in [['True', 'true'], ['False', 'false'], ['Null', '\%(null\|\~\)']]
  execute 'syntax match switchpost' . s:group . ' /' . s:pattern . s:end . '/'
  execute 'syntax match switchpost' . s:group . ' /' . s:pattern . s:flow_end . '/ contained'
  execute 'syntax cluster switchpostBlock add=switchpost' . s:group
  execute 'syntax cluster switchpostFlow add=switchpost' . s:group
endfor

" ---- References ------------------------------------------------------------------------

execute 'syntax match switchpostRef /[^ \t#,[\]{}"''|>&*!%@`-][^],}[{]\{-}' . s:flow_end . '/ contained'
execute 'syntax match switchpostRefNull /null' . s:flow_end . '/ contained'
syntax region switchpostRefText matchgroup=switchpostQuote start=/"/ skip=/\\./ end=/"/ contained oneline
syntax region switchpostRefText matchgroup=switchpostQuote start=/'/ end=/'/ contained oneline
syntax region switchpostRefFlow matchgroup=switchpostBracket start=/\[/ end=/\]/ contained
      \ contains=switchpostRef,switchpostRefText,switchpostComma,switchpostComment
syntax match switchpostRefItem /-\s\+\%([^ \t]\+\s*:\%(\s\|$\)\)\@!/ contained skipwhite
      \ nextgroup=switchpostRefListed,switchpostRefListedText
execute 'syntax match switchpostRefListed /[^ \t#,[\]{}"''|>&*!%@`-].\{-}' . s:end . '/ contained'
      \ . ' skipwhite skipnl nextgroup=switchpostRefItem'
syntax region switchpostRefListedText matchgroup=switchpostQuote start=/"/ end=/"/ contained oneline
      \ skipwhite skipnl nextgroup=switchpostRefItem
" A condition set is named with its type, wherever it stands.
call s:Value('switchpostSet', '@\%(string\|network\)\.[A-Za-z0-9_.-]\+')
syntax match switchpostSetMark /@\%(string\|network\)\./ contained containedin=switchpostRefText,switchpostSetText

" ---- Regular expressions ---------------------------------------------------------------

syntax cluster switchpostRegex contains=switchpostRegexGroup,switchpostRegexFlags,switchpostRegexClass,
      \switchpostRegexRepeat,switchpostRegexAnchor,switchpostRegexOr,switchpostRegexAny,switchpostRegexEscape
syntax region switchpostPattern matchgroup=switchpostQuote start=/'/ skip=/''/ end=/'/ contained oneline
      \ contains=@switchpostRegex
" In double quotes YAML takes one level of backslashes itself.
syntax region switchpostPattern matchgroup=switchpostQuote start=/"/ skip=/\\./ end=/"/ contained oneline
      \ contains=@switchpostRegex
syntax region switchpostPatternFlow matchgroup=switchpostBracket start=/\[/ end=/\]/ contained
      \ contains=switchpostPattern,switchpostComma,switchpostComment
syntax match switchpostPatternItem /-\s\+/ contained nextgroup=switchpostPatternListed
syntax region switchpostPatternListed matchgroup=switchpostQuote start=/\z(["']\)/ skip=/\\.\|''/ end=/\z1/ contained
      \ oneline contains=@switchpostRegex skipwhite skipnl nextgroup=switchpostPatternItem

syntax match switchpostRegexGroup /(\%(?\%(:\|P\=<\w\+>\)\)\=\|)/ contained
syntax match switchpostRegexFlags /(?[-imsU]\+[:)]/ contained
syntax match switchpostRegexRepeat /\%([*+?]\|{\d\+\%(,\d*\)\=}\)?\=/ contained
syntax match switchpostRegexAnchor /[\^$]/ contained
syntax match switchpostRegexOr /|/ contained
syntax match switchpostRegexAny /\./ contained
syntax match switchpostRegexEscape /\\\{1,2}\%([pP]\%({\^\=\w\+}\|\a\)\|x\%(\x\x\|{\x\+}\)\|[^\\"]\)\|\\["\\]/ contained
syntax region switchpostRegexClass start=/\[\^\=\]\=/ skip=/\\.\|\[:\^\=\a\+:\]/ end=/\]/ contained oneline
      \ contains=switchpostRegexEscape

" ---- Comments --------------------------------------------------------------------------

syntax match switchpostComment /\%(^\|\s\)\zs#.*/ contains=@switchpostNote
syntax match switchpostTitle /^\s*#\s\+\d\d\s\+|.*/
syntax cluster switchpostBlock add=switchpostTitle
syntax cluster switchpostNote contains=switchpostTodo,switchpostNoteKey,switchpostNoteMark
syntax keyword switchpostTodo contained TODO FIXME XXX NOTE
" Settings that are commented out stay readable as settings.
execute 'syntax match switchpostNoteKey /\%(#\s*\%(-\s\+\)\=\)\@8<=' . s:Alternatives(keys(g:switchpost#schema#fields))
      \ . '\.\w\+' . s:colon . '/ contained'
syntax match switchpostNoteMark /\%(#\s\)\@2<=\%(Alternative\|Deferred\|Example\)\>\|#\s*draft\>/ contained

" ---- Mistakes --------------------------------------------------------------------------

" SwitchPost refuses YAML anchors, aliases, tags and merge keys, and tabs as indentation.
syntax match switchpostRefused /\%(:\s\+\|^\s*-\s\+\)\@<=[&*!][^ \t,\]}]*/
syntax match switchpostRefused /^\s*\zs<<\ze\s*:/
syntax match switchpostRefused /^ *\zs\t\+/
" A module the format knows with a field it does not know.
syntax match switchpostUnknown /\w\+/ contained nextgroup=switchpostColon

call s:Fields()

syntax sync fromstart

call switchpost#colors#Apply()

augroup switchpost_colors
  autocmd!
  autocmd ColorScheme * call switchpost#colors#Apply()
  autocmd OptionSet background,termguicolors call switchpost#colors#Apply()
augroup END

let b:current_syntax = 'switchpost'

delfunction s:Alternatives
delfunction s:Key
delfunction s:Value
delfunction s:Fields
unlet s:families s:references s:patterns s:verdicts s:stages s:colon s:end s:flow_end
      \ s:host s:port s:ipv4 s:ipv6 s:direction s:names s:group s:pattern
let &cpo = s:cpo_save
unlet s:cpo_save
