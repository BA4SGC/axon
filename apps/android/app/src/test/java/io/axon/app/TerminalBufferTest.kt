package io.axon.app

import io.axon.app.state.TerminalBuffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TerminalBufferTest {
    @Test
    fun stripsAnsiEscapeCodesAndHandlesCarriageReturnAndBackspace() {
        val buf = TerminalBuffer()
        buf.append("\u001B[32mhello\u001B[0m world\r\n")
        buf.append("abx\bc\r123")
        assertEquals("hello world\n123", buf.snapshot())
    }

    @Test
    fun rendersTmuxAltScreenPromptCleanlyWithoutCharsetGarbageOrBlankFlood() {
        val buf = TerminalBuffer()
        val tmuxInitial = buildString {
            append("\u001B[?1049h\u001B[H\u001B[2J\u001B(B\u001B[m")
            append("\u001B[1;1H\u001B[32m\u001B[1mwanghao@host\u001B(B\u001B[m:\u001B[34m~/axon\u001B(B\u001B[m$ \u001B[K\r\n")
            repeat(22) { append("\u001B[K\r\n") }
            append("\u001B[30m\u001B[42m[axon-0] 0:bash*\u001B(B\u001B[m")
        }
        val rendered = buf.append(tmuxInitial)
        assertTrue(rendered.contains("wanghao@host:~/axon$"))
        assertTrue(rendered.contains("[axon-0] 0:bash*"))
        assertFalse(rendered.contains("(B"))
        assertTrue(rendered.lines().size <= 4)
    }

    @Test
    fun enforcesMaxScrollbackCapacity() {
        val buf = TerminalBuffer(maxChars = 64)
        for (i in 1..20) {
            buf.append("line-$i-abcdef\n")
        }
        assertTrue(buf.snapshot().length <= 64)
        assertTrue(buf.snapshot().contains("line-20"))
    }
}
