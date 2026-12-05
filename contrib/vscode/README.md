# okena.conf in VS Code (and editors that read TextMate grammars)

```sh
cp -r contrib/vscode ~/.vscode/extensions/okena-config
```

Then reload the window: `okena.conf` and `*.okena` files are highlighted
(directives, blocks, options, `${variables}`, sizes, durations, addresses,
paths, regexes) and `#` comments and `{ }` work as the editor expects.
`syntaxes/okena.tmLanguage.json` is a TextMate grammar: Sublime Text, Zed,
Helix's tree-sitter-less mode, GitHub's linguist and others read the same.
