from fabriclib.common.errors import ValidationError


def _tokens(text):
    """Purpose: split nginx configuration text into tokens as nginx's own reader does: words, quoted strings, and the
             delimiters `;`, `{` and `}`; a `#` at the start of a word comments to the end of the line.
    Inputs:  text — the configuration text.
    Returns: list of (kind, value, line, raw): kind "word" or the delimiter itself; a quoted string is a word without
             its quotes; raw is the token exactly as written (with its quotes).
    Fails:   ValidationError for an unclosed quote, a control character, `${` (a variable in braces, which nginx
             reads inside a word and would hide a brace from this reader), or a quote or `}` inside a word (nginx
             reads those as plain characters there).
    Feeds:   nginx_statements."""
    out, i, line, n = [], 0, 1, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in " \t\r":
            i += 1
        elif ord(c) < 32 or c == "\x7f":
            raise ValidationError(f"line {line}: a control character is not allowed")
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in ";{}":
            out.append((c, c, line, c))
            i += 1
        elif c in "\"'":
            start, j, buf = line, i + 1, []
            while j < n and text[j] != c:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j])
                j += 1
            if j >= n:
                raise ValidationError(f"line {start}: a quote is not closed")
            if j + 1 < n and text[j + 1] not in " \t\r\n;{}":
                raise ValidationError(f"line {line}: a quoted string must be followed by a space, `;` or a brace")
            out.append(("word", "".join(buf), start, text[i:j + 1]))
            i = j + 1
        else:
            j = i                                   # nginx ends a word only at a space, `;` or `{`
            while j < n and text[j] not in " \t\r\n;{" and ord(text[j]) >= 32:
                if text[j] in "\"'}\\":             # nginx reads these inside a word as it alone does: refused, so
                    raise ValidationError(          # nothing means one thing here and another to nginx
                        f"line {line}: a quote, `}}` or backslash inside a word is not allowed; quote the word")
                j += 1
            word = text[i:j]
            if "$" in word and j < n and text[j] == "{" and word.endswith("$"):
                raise ValidationError(f"line {line}: `${{` is not allowed; write the variable without braces")
            out.append(("word", word, line, word))
            i = j
    return out


def nginx_statements(text):
    """Purpose: read a piece of nginx configuration into its statements and blocks, for fabric's checks of an app's
             custom section (manual 1.8.10.7): what nginx would read, so nothing passes the check that nginx reads
             differently.
    Inputs:  text — the configuration text.
    Returns: list of statements: {"name", "args" (list of str), "raw" (the name and arguments exactly as written,
             quotes kept: written back, nginx reads the same), "line", "block" (None, or the list of statements inside
             its braces)}.
    Fails:   ValidationError naming the line: an unclosed quote or brace, a `}` with no block, a statement with no
             name, or one not ended by `;` or a block.
    Feeds:   proxy/check_custom_section, proxy/render_app_conf."""
    toks = _tokens(text)
    root, stack, cur = [], [], []
    stmts = root
    for kind, value, line, raw in toks:
        if kind == "word":
            cur.append((value, line, raw))
        elif kind == ";":
            if not cur:
                raise ValidationError(f"line {line}: a `;` with no directive before it")
            stmts.append({"name": cur[0][0], "args": [w[0] for w in cur[1:]], "raw": [w[2] for w in cur],
                          "line": cur[0][1], "block": None})
            cur = []
        elif kind == "{":
            if not cur:
                raise ValidationError(f"line {line}: a `{{` with no directive before it")
            st = {"name": cur[0][0], "args": [w[0] for w in cur[1:]], "raw": [w[2] for w in cur], "line": cur[0][1],
                  "block": []}
            stmts.append(st)
            stack.append(stmts)
            stmts, cur = st["block"], []
        else:
            if cur:
                raise ValidationError(f"line {cur[0][1]}: `{cur[0][0]}` is not ended by `;`")
            if not stack:
                raise ValidationError(f"line {line}: a `}}` closes no block")
            stmts = stack.pop()
    if cur:
        raise ValidationError(f"line {cur[0][1]}: `{cur[0][0]}` is not ended by `;`")
    if stack:
        raise ValidationError("a `{` is not closed by `}`")
    return root
