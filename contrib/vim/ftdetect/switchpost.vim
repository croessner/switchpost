" Recognize SwitchPost configurations among YAML files, by their place or their content.

augroup switchpost_detect
  autocmd!
  autocmd BufNewFile,BufRead *.yaml,*.yml call s:Detect()
augroup END

function! s:Detect() abort
  let l:path = expand('<afile>:p')

  if l:path =~# '/switchpost\%(\.[^/]*\)\=\.ya\=ml$' || l:path =~# '^/etc/switchpost/' || s:HasContent()
    setlocal filetype=yaml.switchpost
  endif
endfunction

" Module keys at the left margin that no other format uses, or a nested core block.
" Names such as logging.level or redis.mode alone prove nothing.
function! s:HasContent() abort
  let l:lines = getline(1, 1000)

  if match(l:lines, '^\%(core\|smtpd\|routing\|cleanup\|tlsrpt\|nauthilus\|milter\|lookup\|mcp\|jmap\)\.\h\w*\s*:\%(\s\|$\)') >= 0
    return 1
  endif

  let l:core = match(l:lines, '^core\s*:\s*\%(#.*\)\=$')

  return l:core >= 0
        \ && match(l:lines, '^\s\+\%(core\.\)\=\%(instances\|postmaster\|includes\|env_ref\)\s*:', l:core) >= 0
endfunction
