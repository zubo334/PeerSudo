package dev.peersudo.approver

import kotlin.test.Test
import kotlin.test.assertEquals

class DisplayTest {
    @Test
    fun commandLinesWrapOnlyAtSpacesAndLookTheSame() {
        val line = """"C:\Windows\whoami.exe" /groups "two words" 日本語"""
        val wrapped = wrapAtSpaces(line)
        assertEquals(line, wrapped.replace("\u2060", ""))
        assertEquals("\"\u2060C\u2060:\u2060\\\u2060Windows", wrapped.substringBefore("\u2060\\\u2060whoami"))
        assertEquals("/\u2060groups", wrapped.split(' ')[1])
        assertEquals("日本語", wrapped.split(' ').last())
    }

    @Test
    fun hiddenCharactersAreShownAndOrdinaryTextIsNot() {
        assertEquals("a⟨U+202E⟩b ⟨U+200B⟩c", reveal("a\u202Eb \u200Bc"))
        assertEquals("tag ⟨U+E0041⟩", reveal("tag \uDB40\uDC41"))
        assertEquals("lone⟨U+000D⟩cr", reveal("lone\rcr"))
        val plain = "Restart-Service sshd\n\t# 再起動 \uD83D\uDE00"
        assertEquals(plain, reveal(plain))
        assertEquals("one\ntwo\n", reveal("one\r\ntwo\r\n"))
    }
}
