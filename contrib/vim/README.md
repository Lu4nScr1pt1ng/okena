# okena.conf in Vim and Neovim

```sh
mkdir -p ~/.vim && cp -r contrib/vim/syntax contrib/vim/ftdetect ~/.vim/
# Neovim: ~/.config/nvim instead of ~/.vim
```

`okena.conf`, `*.okena` and `*/okena/*.conf` are recognized. Directives
(every one okena knows, from its schema), blocks, `key=value` options,
`${variables}`, sizes and durations, addresses, paths and `~regexes` each
get their color.
