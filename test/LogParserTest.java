import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

/**
 * LogParserTest
 * PURPOSE: Unit tests for LogParser: reading SSH login lines from auth.log,
 *          skipping everything else, real lines from the lab VM, messy input,
 *          and the formats it does not support yet.
 */
public class LogParserTest
{
    private static final String FAILED_ROOT =
        "Dec 15 23:40:12 server sshd[2231]: Failed password for root from 185.220.101.4 port 52144 ssh2";
    private static final String ACCEPTED_SHEN =
        "Dec 15 23:41:02 server sshd[2240]: Accepted password for shen from 192.168.1.10 port 50122 ssh2";


    /**
     * PURPOSE: Writes the given lines to a temporary log file and parses it.
     * IMPORT:  pLines - the lines of the log file
     * EXPORT:  LoginEvent[] parsed from the file
     * throws IOException if the temporary file cannot be written or read
     */
    private static LoginEvent[] parseLines(String... pLines) throws IOException
    {
        Path file = Files.createTempFile("auth", ".log");
        LoginEvent[] events;

        try
        {
            Files.write(file, Arrays.asList(pLines), StandardCharsets.UTF_8);
            events = new LogParser(file.toString()).parse();
        }
        finally
        {
            Files.deleteIfExists(file);
        }

        return events;
    }


    // ---------- reading login lines ----------

    @Test
    public void readsFailedLogin()
    {
        LoginEvent[] events = assertParses(FAILED_ROOT);

        assertEquals(1, events.length);
        assertEquals("Dec 15 23:40:12", events[0].getTimestamp());
        assertEquals("185.220.101.4", events[0].getIp());
        assertEquals("root", events[0].getUsername());
        assertTrue(events[0].isFailed());
    }

    @Test
    public void readsAcceptedLogin()
    {
        LoginEvent[] events = assertParses(ACCEPTED_SHEN);

        assertEquals(1, events.length);
        assertEquals("shen", events[0].getUsername());
        assertEquals("192.168.1.10", events[0].getIp());
        assertTrue(events[0].isSuccess());
    }

    @Test
    public void readsInvalidUserLine()
    {
        // usernames that don't exist are logged as "invalid user <name>"
        LoginEvent[] events = assertParses(
            "Dec 15 23:40:20 server sshd[2235]: Failed password for invalid user test from 185.220.101.4 port 52160 ssh2");

        assertEquals(1, events.length);
        assertEquals("test", events[0].getUsername());
        assertTrue(events[0].isFailed());
    }

    @Test
    public void readsSingleDigitDayWithTwoSpaces()
    {
        // syslog pads single-digit days: "Dec  5", not "Dec 5"
        LoginEvent[] events = assertParses(
            "Dec  5 09:01:44 server sshd[812]: Failed password for admin from 45.33.12.88 port 40022 ssh2");

        assertEquals(1, events.length);
        assertEquals("Dec  5 09:01:44", events[0].getTimestamp());
    }

    @Test
    public void readsIpv6Address()
    {
        LoginEvent[] events = assertParses(
            "Dec 15 23:40:12 server sshd[2231]: Failed password for root from ::1 port 52144 ssh2");

        assertEquals(1, events.length);
        assertEquals("::1", events[0].getIp());
    }

    @Test
    public void keepsFileOrder()
    {
        LoginEvent[] events = assertParses(FAILED_ROOT, ACCEPTED_SHEN);

        assertEquals(2, events.length);
        assertEquals("root", events[0].getUsername());
        assertEquals("shen", events[1].getUsername());
    }


    // ---------- real lines from the lab VM (Ubuntu 20.04) ----------

    @Test
    public void readsRealLabVmLines()
    {
        LoginEvent[] events = assertParses(
            "Dec 17 13:29:23 shen-VirtualBox sshd[23768]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=shen",
            "Dec 17 13:29:25 shen-VirtualBox sshd[23768]: Failed password for shen from 127.0.0.1 port 57582 ssh2",
            "Dec 17 13:29:29 shen-VirtualBox sshd[23768]: Failed password for shen from 127.0.0.1 port 57582 ssh2",
            "Dec 17 13:29:38 shen-VirtualBox sshd[23768]: Accepted password for shen from 127.0.0.1 port 57582 ssh2",
            "Dec 17 13:30:01 shen-VirtualBox CRON[23871]: pam_unix(cron:session): session opened for user root by (uid=0)");

        assertEquals(3, events.length);
        assertTrue(events[0].isFailed());
        assertTrue(events[1].isFailed());
        assertTrue(events[2].isSuccess());
        assertEquals("127.0.0.1", events[2].getIp());
    }


    // ---------- skipping everything else ----------

    @Test
    public void skipsNonLoginLines()
    {
        LoginEvent[] events = assertParses(
            "Dec 15 23:30:01 server CRON[1111]: pam_unix(cron:session): session opened for user root by (uid=0)",
            "Dec 15 23:40:11 server sshd[2231]: pam_unix(sshd:auth): authentication failure; rhost=185.220.101.4  user=root",
            "Dec 15 23:40:30 server sshd[2231]: error: maximum authentication attempts exceeded for root from 185.220.101.4 port 52144 ssh2 [preauth]",
            "Dec 15 23:40:31 server sshd[2231]: Connection closed by authenticating user root 185.220.101.4 port 52144 [preauth]",
            "garbage line here",
            "");

        assertEquals(0, events.length);
    }

    @Test
    public void skipsSudoLineThatMentionsFailedPassword()
    {
        // found in the lab log: sudo records the grep command, which contains
        // "Failed password for victim" but is not a login attempt
        LoginEvent[] events = assertParses(
            "Dec 17 14:04:52 shen-VirtualBox sudo:     shen : TTY=pts/0 ; PWD=/home/shen ; USER=root ; COMMAND=/usr/bin/grep -c Failed password for victim /var/log/auth.log");

        assertEquals(0, events.length);
    }

    @Test
    public void survivesNullBytesAndKeepsReading()
    {
        // found in the lab log: a line starting with null bytes after an unclean shutdown
        String corrupted = "\u0000\u0000\u0000\u0000\u0000Nov 11 10:00:49 shen-VirtualBox systemd-logind[647]: New seat seat0.";
        LoginEvent[] events = assertParses(FAILED_ROOT, corrupted, ACCEPTED_SHEN);

        assertEquals(2, events.length);
        assertEquals("root", events[0].getUsername());
        assertEquals("shen", events[1].getUsername());
    }

    @Test
    public void emptyFileGivesNoEvents()
    {
        assertEquals(0, assertParses().length);
    }


    // ---------- bad input ----------

    @Test
    public void missingFileThrowsIOException()
    {
        LogParser parser = new LogParser("this/file/does/not/exist.log");
        assertThrows(IOException.class, () -> parser.parse());
    }

    @Test
    public void rejectsNullPath()
    {
        assertThrows(IllegalArgumentException.class, () -> new LogParser(null));
    }

    @Test
    public void rejectsEmptyPath()
    {
        assertThrows(IllegalArgumentException.class, () -> new LogParser("   "));
    }


    // ---------- known limitations (see README) ----------
    // These record what the parser does NOT support yet. If one of these
    // formats gets added, update the matching test to expect it.

    @Test
    public void limitationIsoTimestampsNotRead()
    {
        // newer systems can write "2026-12-15T23:40:12..." instead of "Dec 15 23:40:12"
        LoginEvent[] events = assertParses(
            "2026-12-15T23:40:12.123456+05:30 server sshd[2231]: Failed password for root from 185.220.101.4 port 52144 ssh2");

        assertEquals(0, events.length);
    }

    @Test
    public void limitationSshdSessionNotRead()
    {
        // newer OpenSSH versions log as "sshd-session" instead of "sshd"
        LoginEvent[] events = assertParses(
            "Dec 15 23:40:12 server sshd-session[2231]: Failed password for root from 185.220.101.4 port 52144 ssh2");

        assertEquals(0, events.length);
    }

    @Test
    public void limitationPublicKeyLoginNotRead()
    {
        LoginEvent[] events = assertParses(
            "Dec 15 23:41:02 server sshd[2240]: Accepted publickey for shen from 192.168.1.10 port 50122 ssh2: RSA SHA256:abc");

        assertEquals(0, events.length);
    }

    @Test
    public void limitationMessageRepeatedNotCounted()
    {
        // syslog can merge repeats into one line; those hidden failures are not counted
        LoginEvent[] events = assertParses(
            "Dec 15 23:40:12 server sshd[2231]: message repeated 3 times: [ Failed password for root from 185.220.101.4 port 52144 ssh2]");

        assertEquals(0, events.length);
    }


    /**
     * PURPOSE: Same as parseLines, but turns an IOException into a test
     *          failure so tests that don't expect one stay short.
     * IMPORT:  pLines - the lines of the log file
     * EXPORT:  LoginEvent[] parsed from the file
     */
    private static LoginEvent[] assertParses(String... pLines)
    {
        LoginEvent[] events = null;

        try
        {
            events = parseLines(pLines);
        }
        catch (IOException e)
        {
            throw new AssertionError("Could not write or read the test log file", e);
        }

        return events;
    }
}