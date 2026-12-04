package dev.peersudo.approver

import kotlin.test.Test
import kotlin.test.assertEquals

class WrapTest {
    @Test
    fun commandLinesWrapOnlyAtSpacesAndLookTheSame() {
        val line = """"C:\Windows\whoami.exe" /groups "two words" 日本語"""
        val wrapped = wrapAtSpaces(line)
        assertEquals(line, wrapped.replace("\u2060", ""))
        assertEquals("\"\u2060C\u2060:\u2060\\\u2060Windows", wrapped.substringBefore("\u2060\\\u2060whoami"))
        assertEquals("/\u2060groups", wrapped.split(' ')[1])
        assertEquals("日本語", wrapped.split(' ').last())
    }
}
