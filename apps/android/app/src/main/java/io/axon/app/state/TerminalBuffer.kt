package io.axon.app.state

class TerminalBuffer(
    private val maxChars: Int = 65_536,
    private val cols: Int = 80,
    private val rows: Int = 28
) {
    private enum class ParseState {
        NORMAL,
        ESC,
        CSI,
        OSC,
        OSC_ESC,
        CHARSET
    }

    private var state = ParseState.NORMAL
    private val csiBuf = StringBuilder(32)
    private val scrollback = ArrayDeque<String>()
    private var grid = Array(rows) { CharArray(cols) { ' ' } }
    private var cursorRow = 0
    private var cursorCol = 0
    private var savedRow = 0
    private var savedCol = 0
    private var scrollTop = 0
    private var scrollBottom = rows - 1
    private var altScreen = false

    @Synchronized
    fun append(rawChunk: String): String {
        for (ch in rawChunk) {
            processChar(ch)
        }
        return snapshot()
    }

    @Synchronized
    fun clear(): String {
        scrollback.clear()
        clearGrid()
        cursorRow = 0
        cursorCol = 0
        savedRow = 0
        savedCol = 0
        scrollTop = 0
        scrollBottom = rows - 1
        altScreen = false
        state = ParseState.NORMAL
        csiBuf.setLength(0)
        return ""
    }

    @Synchronized
    fun snapshot(): String {
        val rendered = buildRenderedLines()
        val joined = rendered.joinToString("\n")
        if (joined.length <= maxChars) {
            return joined
        }
        val drop = joined.length - maxChars
        val nl = joined.indexOf('\n', drop)
        val cut = if (nl in drop until joined.length) nl + 1 else drop
        return joined.substring(cut)
    }

    private fun buildRenderedLines(): List<String> {
        val out = ArrayList<String>(scrollback.size + rows)
        if (!altScreen) {
            out.addAll(scrollback)
        }
        val rawRows = Array(rows) { r -> rowText(r) }
        var lastNonBlank = -1
        for (r in rows - 1 downTo 0) {
            if (rawRows[r].isNotEmpty()) {
                lastNonBlank = r
                break
            }
        }
        if (lastNonBlank < 0) {
            return out
        }
        if (altScreen) {
            var blankRun = 0
            for (r in 0..lastNonBlank) {
                val line = rawRows[r]
                if (line.isEmpty()) {
                    blankRun++
                    if (blankRun == 1 && out.isNotEmpty()) {
                        out.add("")
                    }
                } else {
                    blankRun = 0
                    out.add(line)
                }
            }
        } else {
            for (r in 0..lastNonBlank) {
                out.add(rawRows[r])
            }
        }
        return out
    }

    private fun rowText(row: Int): String {
        val chars = grid[row]
        var end = chars.size
        while (end > 0 && chars[end - 1] == ' ') {
            end--
        }
        return if (end == 0) "" else String(chars, 0, end)
    }

    private fun clearGrid() {
        for (r in 0 until rows) {
            grid[r].fill(' ')
        }
    }

    private fun processChar(ch: Char) {
        when (state) {
            ParseState.NORMAL -> processNormal(ch)
            ParseState.ESC -> processEsc(ch)
            ParseState.CSI -> processCsi(ch)
            ParseState.OSC -> {
                when (ch) {
                    '\u0007' -> state = ParseState.NORMAL
                    '\u001B' -> state = ParseState.OSC_ESC
                }
            }
            ParseState.OSC_ESC -> {
                state = if (ch == '\\') ParseState.NORMAL else ParseState.OSC
            }
            ParseState.CHARSET -> {
                state = ParseState.NORMAL
            }
        }
    }

    private fun processNormal(ch: Char) {
        when (ch) {
            '\u001B' -> state = ParseState.ESC
            '\r' -> cursorCol = 0
            '\n' -> lineFeed()
            '\b' -> if (cursorCol > 0) cursorCol--
            '\t' -> {
                val nextStop = ((cursorCol / 8) + 1) * 8
                cursorCol = nextStop.coerceAtMost(cols - 1)
            }
            '\u0007', '\u0000' -> Unit
            else -> {
                if (ch.code >= 0x20) {
                    putChar(ch)
                }
            }
        }
    }

    private fun processEsc(ch: Char) {
        when (ch) {
            '[' -> {
                csiBuf.setLength(0)
                state = ParseState.CSI
            }
            ']' -> state = ParseState.OSC
            '(', ')', '*', '+' -> state = ParseState.CHARSET
            '7' -> {
                savedRow = cursorRow
                savedCol = cursorCol
                state = ParseState.NORMAL
            }
            '8' -> {
                cursorRow = savedRow.coerceIn(0, rows - 1)
                cursorCol = savedCol.coerceIn(0, cols - 1)
                state = ParseState.NORMAL
            }
            'D' -> {
                lineFeed()
                state = ParseState.NORMAL
            }
            'E' -> {
                cursorCol = 0
                lineFeed()
                state = ParseState.NORMAL
            }
            'M' -> {
                reverseIndex()
                state = ParseState.NORMAL
            }
            'c' -> {
                clearGrid()
                cursorRow = 0
                cursorCol = 0
                scrollTop = 0
                scrollBottom = rows - 1
                state = ParseState.NORMAL
            }
            else -> state = ParseState.NORMAL
        }
    }

    private fun processCsi(ch: Char) {
        if (ch.code in 0x40..0x7E) {
            executeCsi(csiBuf.toString(), ch)
            csiBuf.setLength(0)
            state = ParseState.NORMAL
        } else if (csiBuf.length < 64) {
            csiBuf.append(ch)
        }
    }

    private fun executeCsi(paramsRaw: String, finalChar: Char) {
        if (paramsRaw.startsWith("?")) {
            val nums = parseParams(paramsRaw.substring(1))
            if (finalChar == 'h' && nums.any { it == 1049 || it == 1047 || it == 47 }) {
                altScreen = true
                clearGrid()
                cursorRow = 0
                cursorCol = 0
                scrollTop = 0
                scrollBottom = rows - 1
            } else if (finalChar == 'l' && nums.any { it == 1049 || it == 1047 || it == 47 }) {
                altScreen = false
                scrollTop = 0
                scrollBottom = rows - 1
            }
            return
        }
        if (paramsRaw.startsWith(">") || paramsRaw.startsWith("<") || paramsRaw.startsWith("=")) {
            return
        }
        val params = parseParams(paramsRaw)
        fun p(idx: Int, defaultVal: Int): Int {
            val v = params.getOrNull(idx) ?: 0
            return if (v == 0) defaultVal else v
        }
        when (finalChar) {
            'H', 'f' -> {
                cursorRow = (p(0, 1) - 1).coerceIn(0, rows - 1)
                cursorCol = (p(1, 1) - 1).coerceIn(0, cols - 1)
            }
            'A' -> cursorRow = (cursorRow - p(0, 1)).coerceAtLeast(scrollTop)
            'B' -> cursorRow = (cursorRow + p(0, 1)).coerceAtMost(scrollBottom)
            'C' -> cursorCol = (cursorCol + p(0, 1)).coerceAtMost(cols - 1)
            'D' -> cursorCol = (cursorCol - p(0, 1)).coerceAtLeast(0)
            'E' -> {
                cursorRow = (cursorRow + p(0, 1)).coerceAtMost(scrollBottom)
                cursorCol = 0
            }
            'F' -> {
                cursorRow = (cursorRow - p(0, 1)).coerceAtLeast(scrollTop)
                cursorCol = 0
            }
            'G', '`' -> cursorCol = (p(0, 1) - 1).coerceIn(0, cols - 1)
            'd' -> cursorRow = (p(0, 1) - 1).coerceIn(0, rows - 1)
            'J' -> {
                when (params.getOrNull(0) ?: 0) {
                    0 -> {
                        clearLineFrom(cursorRow, cursorCol)
                        for (r in (cursorRow + 1) until rows) {
                            grid[r].fill(' ')
                        }
                    }
                    1 -> {
                        for (r in 0 until cursorRow) {
                            grid[r].fill(' ')
                        }
                        clearLineTo(cursorRow, cursorCol)
                    }
                    2, 3 -> {
                        clearGrid()
                    }
                }
            }
            'K' -> {
                when (params.getOrNull(0) ?: 0) {
                    0 -> clearLineFrom(cursorRow, cursorCol)
                    1 -> clearLineTo(cursorRow, cursorCol)
                    2 -> grid[cursorRow].fill(' ')
                }
            }
            'L' -> insertLines(p(0, 1))
            'M' -> deleteLines(p(0, 1))
            'P' -> deleteChars(p(0, 1))
            '@' -> insertChars(p(0, 1))
            'X' -> {
                val count = p(0, 1)
                val end = (cursorCol + count).coerceAtMost(cols)
                for (c in cursorCol until end) {
                    grid[cursorRow][c] = ' '
                }
            }
            'S' -> scrollUp(p(0, 1))
            'T' -> scrollDown(p(0, 1))
            'r' -> {
                val top = (p(0, 1) - 1).coerceIn(0, rows - 1)
                val bottom = (p(1, rows) - 1).coerceIn(0, rows - 1)
                if (top < bottom) {
                    scrollTop = top
                    scrollBottom = bottom
                } else {
                    scrollTop = 0
                    scrollBottom = rows - 1
                }
                cursorRow = 0
                cursorCol = 0
            }
            's' -> {
                savedRow = cursorRow
                savedCol = cursorCol
            }
            'u' -> {
                cursorRow = savedRow.coerceIn(0, rows - 1)
                cursorCol = savedCol.coerceIn(0, cols - 1)
            }
            else -> Unit
        }
    }

    private fun parseParams(raw: String): List<Int> {
        if (raw.isEmpty()) {
            return emptyList()
        }
        val cleaned = raw.filter { it.isDigit() || it == ';' }
        if (cleaned.isEmpty()) {
            return emptyList()
        }
        return cleaned.split(';').map { it.toIntOrNull() ?: 0 }
    }

    private fun putChar(ch: Char) {
        if (cursorCol >= cols) {
            cursorCol = 0
            lineFeed()
        }
        grid[cursorRow][cursorCol] = ch
        cursorCol++
    }

    private fun lineFeed() {
        if (cursorRow == scrollBottom) {
            scrollUp(1)
        } else if (cursorRow < rows - 1) {
            cursorRow++
        }
    }

    private fun reverseIndex() {
        if (cursorRow == scrollTop) {
            scrollDown(1)
        } else if (cursorRow > 0) {
            cursorRow--
        }
    }

    private fun scrollUp(count: Int) {
        val steps = count.coerceAtMost(scrollBottom - scrollTop + 1)
        repeat(steps) {
            if (!altScreen && scrollTop == 0) {
                scrollback.addLast(rowText(0))
                while (scrollback.size > 1500) {
                    scrollback.removeFirst()
                }
            }
            for (r in scrollTop until scrollBottom) {
                grid[r] = grid[r + 1]
            }
            grid[scrollBottom] = CharArray(cols) { ' ' }
        }
    }

    private fun scrollDown(count: Int) {
        val steps = count.coerceAtMost(scrollBottom - scrollTop + 1)
        repeat(steps) {
            for (r in scrollBottom downTo scrollTop + 1) {
                grid[r] = grid[r - 1]
            }
            grid[scrollTop] = CharArray(cols) { ' ' }
        }
    }

    private fun insertLines(count: Int) {
        if (cursorRow !in scrollTop..scrollBottom) {
            return
        }
        val steps = count.coerceAtMost(scrollBottom - cursorRow + 1)
        repeat(steps) {
            for (r in scrollBottom downTo cursorRow + 1) {
                grid[r] = grid[r - 1]
            }
            grid[cursorRow] = CharArray(cols) { ' ' }
        }
    }

    private fun deleteLines(count: Int) {
        if (cursorRow !in scrollTop..scrollBottom) {
            return
        }
        val steps = count.coerceAtMost(scrollBottom - cursorRow + 1)
        repeat(steps) {
            for (r in cursorRow until scrollBottom) {
                grid[r] = grid[r + 1]
            }
            grid[scrollBottom] = CharArray(cols) { ' ' }
        }
    }

    private fun deleteChars(count: Int) {
        val row = grid[cursorRow]
        val n = count.coerceAtMost(cols - cursorCol)
        for (c in cursorCol until cols - n) {
            row[c] = row[c + n]
        }
        for (c in cols - n until cols) {
            row[c] = ' '
        }
    }

    private fun insertChars(count: Int) {
        val row = grid[cursorRow]
        val n = count.coerceAtMost(cols - cursorCol)
        for (c in cols - 1 downTo cursorCol + n) {
            row[c] = row[c - n]
        }
        for (c in cursorCol until cursorCol + n) {
            row[c] = ' '
        }
    }

    private fun clearLineFrom(row: Int, col: Int) {
        val start = col.coerceIn(0, cols)
        for (c in start until cols) {
            grid[row][c] = ' '
        }
    }

    private fun clearLineTo(row: Int, col: Int) {
        val end = col.coerceIn(0, cols - 1)
        for (c in 0..end) {
            grid[row][c] = ' '
        }
    }
}
