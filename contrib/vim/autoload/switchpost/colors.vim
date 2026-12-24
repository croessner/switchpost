" Colors of the SwitchPost syntax, for dark and light backgrounds.
"
" let g:switchpost_colors = 'theme'   takes the colors of the color scheme instead.
" A highlight command of your own for one of the groups always wins.

" group: [dark GUI, dark terminal, light GUI, light terminal, attributes, group of the color scheme]
let s:colors = {
      \ 'Core':         ['#82aaff', 111, '#1d4ed8',  26, '', 'Statement'],
      \ 'Inbound':      ['#4fd6f0',  81, '#0e7490',  30, '', 'Statement'],
      \ 'Filter':       ['#ff9ecb', 212, '#be185d', 162, '', 'Statement'],
      \ 'Route':        ['#ffae57', 215, '#b45309', 130, '', 'Statement'],
      \ 'Store':        ['#8bd48f', 114, '#2f7d32',  28, '', 'Statement'],
      \ 'Lookup':       ['#c5dd6b', 185, '#64730a',  64, '', 'Statement'],
      \ 'Trust':        ['#ff7b85', 210, '#c81e3a', 161, '', 'Statement'],
      \ 'Observe':      ['#a3adc9', 146, '#5b6785',  60, '', 'Statement'],
      \ 'Dot':          ['#5f6b80', 242, '#9aa3b2', 247, '', 'Delimiter'],
      \ 'Field':        ['#d6deeb', 253, '#1f2937', 235, '', 'Identifier'],
      \ 'Name':         ['#ffd75f', 221, '#8a5a00',  94, 'bold', 'Type'],
      \ 'Ref':          ['#ffd75f', 221, '#8a5a00',  94, 'underline', 'Type'],
      \ 'SetMark':      ['#c792ea', 176, '#7c3aed',  92, '', 'Special'],
      \ 'Word':         ['#c792ea', 176, '#7c3aed',  92, '', 'Constant'],
      \ 'Permit':       ['#5af78e',  84, '#15803d',  28, 'bold', 'Constant'],
      \ 'Refuse':       ['#ff5c57', 203, '#c81010', 160, 'bold', 'Constant'],
      \ 'Defer':        ['#ff9f43', 214, '#b45309', 130, 'bold', 'Constant'],
      \ 'True':         ['#5af78e',  84, '#15803d',  28, '', 'Boolean'],
      \ 'False':        ['#e8707a', 168, '#b4233c', 125, '', 'Boolean'],
      \ 'Null':         ['#9a86b8', 103, '#6d5a8c',  97, 'italic', 'Constant'],
      \ 'Number':       ['#f99157', 209, '#c2410c', 166, '', 'Number'],
      \ 'Unit':         ['#f2c49b', 223, '#92602f',  95, '', 'Special'],
      \ 'Address':      ['#56b6ff',  75, '#0369a1',  25, '', 'Number'],
      \ 'Prefix':       ['#9ad0ff', 153, '#4b88b0',  67, '', 'Special'],
      \ 'Port':         ['#f99157', 209, '#c2410c', 166, '', 'Special'],
      \ 'Host':         ['#7fdbca', 116, '#0f766e',  30, '', 'String'],
      \ 'Mail':         ['#f5a3ff', 219, '#a21caf', 127, '', 'String'],
      \ 'Url':          ['#7aa2f7', 111, '#1d4ed8',  26, 'underline', 'Underlined'],
      \ 'Path':         ['#c8b48a', 180, '#7a5c1e',  94, '', 'String'],
      \ 'Digest':       ['#8fa3bf', 109, '#516580',  60, '', 'Number'],
      \ 'Text':         ['#b5d99c', 150, '#3f6212',  58, '', 'String'],
      \ 'Quote':        ['#6d8a60',  65, '#8aa07a', 108, '', 'Delimiter'],
      \ 'Escape':       ['#ffb86c', 215, '#b45309', 130, '', 'SpecialChar'],
      \ 'Placeholder':  ['#ff79c6', 212, '#be185d', 162, 'bold', 'Special'],
      \ 'SecretMark':   ['#ff79c6', 212, '#be185d', 162, '', 'Special'],
      \ 'Secret':       ['#c8b48a', 180, '#7a5c1e',  94, 'italic', 'String'],
      \ 'Pattern':      ['#f1e6b2', 229, '#4d4a1f',  58, '', 'String'],
      \ 'RegexGroup':   ['#ff79c6', 212, '#be185d', 162, 'bold', 'Special'],
      \ 'RegexFlags':   ['#9a86b8', 103, '#6d5a8c',  97, '', 'PreProc'],
      \ 'RegexClass':   ['#4fd6f0',  81, '#0e7490',  30, '', 'Type'],
      \ 'RegexRepeat':  ['#f99157', 209, '#c2410c', 166, 'bold', 'Operator'],
      \ 'RegexAnchor':  ['#ff5c57', 203, '#c81010', 160, 'bold', 'Special'],
      \ 'RegexOr':      ['#ff79c6', 212, '#be185d', 162, 'bold', 'Special'],
      \ 'RegexAny':     ['#82aaff', 111, '#1d4ed8',  26, 'bold', 'Special'],
      \ 'RegexEscape':  ['#8bd48f', 114, '#2f7d32',  28, '', 'SpecialChar'],
      \ 'Bracket':      ['#8a94a8', 246, '#6b7280', 243, '', 'Delimiter'],
      \ 'Comment':      ['#6f7d95', 244, '#7b8494', 245, 'italic', 'Comment'],
      \ 'Title':        ['#82aaff', 111, '#1d4ed8',  26, 'bold', 'Title'],
      \ 'Todo':         ['#ffd75f', 221, '#8a5a00',  94, 'bold,reverse', 'Todo'],
      \ 'NoteKey':      ['#9fb0cc', 146, '#4b5a75',  60, '', 'SpecialComment'],
      \ 'NoteMark':     ['#c792ea', 176, '#7c3aed',  92, '', 'SpecialComment'],
      \ 'Unknown':      ['#ff5c57', 203, '#c81010', 160, 'underline', 'Error'],
      \ }

let s:links = {
      \ 'Document': 'Bracket', 'Dash': 'Bracket', 'DashNext': 'Bracket', 'Comma': 'Bracket', 'Colon': 'Dot',
      \ 'RefColon': 'Dot', 'PatternColon': 'Dot', 'RefItem': 'Bracket', 'PatternItem': 'Bracket',
      \ 'RefText': 'Ref', 'RefNull': 'Null', 'RefListed': 'Ref', 'RefListedText': 'Ref', 'Set': 'Ref',
      \ 'PatternListed': 'Pattern',
      \ 'Plain': 'Text', 'PlainFlow': 'Text', 'BlockText': 'Text', 'Duration': 'Number', 'FlowKey': 'Name',
      \ 'FlowModule': 'Core', 'FlowDot': 'Dot', 'FlowField': 'Field', 'Refused': 'Unknown',
      \ }

" The settings this script made, to tell them from those of the user.
let s:own = {}

function! switchpost#colors#Apply() abort
  let l:theme = get(g:, 'switchpost_colors', '') ==# 'theme' || !s:ManyColors()
  let l:light = &background ==# 'light'

  for [l:name, l:color] in items(s:colors)
    let l:group = 'switchpost' . l:name

    let l:setting = s:Setting(l:group)

    " Neither unset nor made here: the user's.
    if l:setting !=# '' && l:setting !=# get(s:own, l:group, '')
      continue
    endif

    if l:theme
      execute 'highlight! link ' . l:group . ' ' . l:color[5]
    else
      let l:attributes = empty(l:color[4]) ? 'NONE' : l:color[4]
      execute 'highlight! link ' . l:group . ' NONE'
      execute printf('highlight %s guifg=%s ctermfg=%d gui=%s cterm=%s', l:group,
            \ l:color[l:light ? 2 : 0], l:color[l:light ? 3 : 1], l:attributes, l:attributes)
    endif

    let s:own[l:group] = s:Setting(l:group)
  endfor

  for [l:name, l:target] in items(s:links)
    execute 'highlight default link switchpost' . l:name . ' switchpost' . l:target
  endfor
endfunction

function! s:ManyColors() abort
  return has('gui_running') || (exists('&termguicolors') && &termguicolors) || str2nr(&t_Co) >= 256 || has('nvim')
endfunction

" What a group is set to, or nothing.
function! s:Setting(group) abort
  let l:setting = hlexists(a:group) ? execute('highlight ' . a:group) : ''

  return l:setting =~# '\<cleared\>' ? '' : l:setting
endfunction
