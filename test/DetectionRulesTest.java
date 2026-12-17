import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;

import org.junit.jupiter.api.Test;

/**
 * DetectionRulesTest
 * PURPOSE: Unit tests for DetectionRules: the sliding window, brute force,
 *          password spraying and severity rules, including edge cases.
 */
public class DetectionRulesTest
{
    private static final String IP = "185.220.101.4";

    /**
     * PURPOSE: Makes an auth.log timestamp a number of seconds after
     *          Dec 15 23:00:00, e.g. 75 -> "Dec 15 23:01:15".
     * IMPORT:  pSecondsAfter - seconds after 23:00:00 (must stay within the hour)
     * EXPORT:  String timestamp
     */
    private static String time(int pSecondsAfter)
    {
        return String.format("Dec 15 23:%02d:%02d", pSecondsAfter / 60, pSecondsAfter % 60);
    }

    private static LoginEvent fail(String pTime, String pUser)
    {
        return new LoginEvent(pTime, IP, pUser, false);
    }

    private static LoginEvent success(String pTime, String pUser)
    {
        return new LoginEvent(pTime, IP, pUser, true);
    }

    /**
     * PURPOSE: Builds pCount failures for "root", pGap seconds apart.
     */
    private static ArrayList<LoginEvent> failures(int pCount, int pGap)
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        for (int i = 0; i < pCount; i++)
        {
            events.add(fail(time(i * pGap), "root"));
        }
        return events;
    }


    // ---------- getMaxFailuresInWindow ----------

    @Test
    public void windowCountsFastBurst()
    {
        assertEquals(12, DetectionRules.getMaxFailuresInWindow(failures(12, 3)));
    }

    @Test
    public void windowIgnoresSpreadOutFailures()
    {
        // 61 seconds apart, so no two failures share a 60 second window
        assertEquals(1, DetectionRules.getMaxFailuresInWindow(failures(12, 61)));
    }

    @Test
    public void windowIncludesExactly60SecondsApart()
    {
        assertEquals(2, DetectionRules.getMaxFailuresInWindow(failures(2, 60)));
    }

    @Test
    public void windowFindsBurstInsideLongerAttack()
    {
        ArrayList<LoginEvent> events = failures(5, 120);   // slow: 23:00 to 23:08
        for (int i = 0; i < 15; i++)
        {
            events.add(fail(time(900 + i), "admin"));      // fast: 23:15:00 to 23:15:14
        }
        assertEquals(15, DetectionRules.getMaxFailuresInWindow(events));
    }

    @Test
    public void windowIgnoresSuccessfulLogins()
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        for (int i = 0; i < 5; i++)
        {
            events.add(success(time(i), "shen"));
        }
        events.add(fail(time(10), "root"));
        assertEquals(1, DetectionRules.getMaxFailuresInWindow(events));
    }

    @Test
    public void windowHandlesNewYear()
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        for (int i = 0; i < 6; i++)
        {
            events.add(fail("Dec 31 23:59:" + (30 + i * 5), "root"));
        }
        for (int i = 0; i < 6; i++)
        {
            events.add(fail("Jan  1 00:00:0" + i, "root"));
        }
        assertEquals(12, DetectionRules.getMaxFailuresInWindow(events));
    }

    @Test
    public void windowEmptyListIsZero()
    {
        assertEquals(0, DetectionRules.getMaxFailuresInWindow(new ArrayList<LoginEvent>()));
    }

    @Test
    public void windowRejectsNull()
    {
        assertThrows(IllegalArgumentException.class, () -> DetectionRules.getMaxFailuresInWindow(null));
    }

    @Test
    public void windowRejectsUnknownTimestampFormat()
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        events.add(fail("2026-12-15T23:40:12", "root"));
        assertThrows(IllegalArgumentException.class, () -> DetectionRules.getMaxFailuresInWindow(events));
    }


    // ---------- isBruteForce ----------

    @Test
    public void bruteForceAtThreshold()
    {
        assertTrue(DetectionRules.isBruteForce(failures(DetectionRules.BRUTE_FORCE_THRESHOLD, 1)));
    }

    @Test
    public void noBruteForceJustBelowThreshold()
    {
        assertFalse(DetectionRules.isBruteForce(failures(DetectionRules.BRUTE_FORCE_THRESHOLD - 1, 1)));
    }

    @Test
    public void noBruteForceWhenSlow()
    {
        assertFalse(DetectionRules.isBruteForce(failures(20, 61)));
    }


    // ---------- isPasswordSpray ----------

    @Test
    public void sprayWithEnoughUsernames()
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        String[] users = {"root", "admin", "test", "ubuntu", "oracle"};
        for (int i = 0; i < users.length; i++)
        {
            events.add(fail(time(i), users[i]));
        }
        assertTrue(DetectionRules.isPasswordSpray(events));
    }

    @Test
    public void noSprayJustBelowMinimum()
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        String[] users = {"root", "admin", "test", "ubuntu"};
        for (int i = 0; i < users.length; i++)
        {
            events.add(fail(time(i), users[i]));
        }
        assertFalse(DetectionRules.isPasswordSpray(events));
    }

    @Test
    public void noSprayForOneUsernameRepeated()
    {
        assertFalse(DetectionRules.isPasswordSpray(failures(50, 1)));
    }

    @Test
    public void sprayIgnoresSuccessfulLogins()
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();
        String[] users = {"root", "admin", "test", "ubuntu"};
        for (int i = 0; i < users.length; i++)
        {
            events.add(fail(time(i), users[i]));
        }
        events.add(success(time(10), "shen"));
        assertFalse(DetectionRules.isPasswordSpray(events));
    }

    @Test
    public void sprayRejectsNull()
    {
        assertThrows(IllegalArgumentException.class, () -> DetectionRules.isPasswordSpray(null));
    }


    // ---------- getSeverity ----------

    @Test
    public void severityBoundaries()
    {
        assertEquals("LOW", DetectionRules.getSeverity(0));
        assertEquals("LOW", DetectionRules.getSeverity(19));
        assertEquals("MEDIUM", DetectionRules.getSeverity(20));
        assertEquals("MEDIUM", DetectionRules.getSeverity(49));
        assertEquals("HIGH", DetectionRules.getSeverity(50));
    }

    @Test
    public void severityRejectsNegative()
    {
        assertThrows(IllegalArgumentException.class, () -> DetectionRules.getSeverity(-1));
    }
}
