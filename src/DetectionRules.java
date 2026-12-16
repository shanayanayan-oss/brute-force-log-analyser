import java.util.ArrayList;
import java.util.HashSet;

/**
 * DetectionRules
 * PURPOSE: Holds the rules that decide whether one IP's login activity is an
 *          attack: time-window brute force, password spraying and severity.
 *          Analyser gathers the events; these methods make the decisions.
 */
public class DetectionRules
{
    public static final int BRUTE_FORCE_THRESHOLD = 10;
    public static final int WINDOW_SECONDS = 60;
    public static final int SPRAY_MIN_USERNAMES = 5;
    public static final int MEDIUM_MULTIPLIER = 2;   // 20+ failures in a window
    public static final int HIGH_MULTIPLIER = 5;     // 50+ failures in a window

    private static final String MONTHS = "JanFebMarAprMayJunJulAugSepOctNovDec";
    private static final int[] DAYS_BEFORE_MONTH =
        {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    private static final long SECONDS_PER_DAY = 86400L;
    private static final long SECONDS_PER_YEAR = 365L * SECONDS_PER_DAY;


    /**
     * PURPOSE: Finds the highest number of failures from one IP inside any
     *          WINDOW_SECONDS time window, using a sliding window.
     * IMPORT:  ipEvents - all events from one IP, in file order
     * EXPORT:  int the most failures found in any window (0 if none)
     * throws IllegalArgumentException if ipEvents is null
     */
    public static int getMaxFailuresInWindow(ArrayList<LoginEvent> ipEvents)
    {
        checkEvents(ipEvents);
        ArrayList<Long> failTimes = getFailureTimes(ipEvents);
        int max = 0;
        int left = 0;

        for (int right = 0; right < failTimes.size(); right++)
        {
            // shrink the window from the left until it spans WINDOW_SECONDS or less
            while (failTimes.get(right) - failTimes.get(left) > WINDOW_SECONDS)
            {
                left++;
            }

            int inWindow = right - left + 1;
            if (inWindow > max)
            {
                max = inWindow;
            }
        }

        return max;
    }


    /**
     * PURPOSE: Decides whether an IP is brute forcing.
     * IMPORT:  ipEvents - all events from one IP, in file order
     * EXPORT:  true if the failures in any window reach BRUTE_FORCE_THRESHOLD
     * throws IllegalArgumentException if ipEvents is null
     */
    public static boolean isBruteForce(ArrayList<LoginEvent> ipEvents)
    {
        return getMaxFailuresInWindow(ipEvents) >= BRUTE_FORCE_THRESHOLD;
    }


    /**
     * PURPOSE: Rates how serious an attack is.
     * IMPORT:  failuresInWindow - most failures in any window
     * EXPORT:  "HIGH" (5x threshold or more), "MEDIUM" (2x or more), else "LOW"
     * throws IllegalArgumentException if failuresInWindow is negative
     */
    public static String getSeverity(int failuresInWindow)
    {
        if (failuresInWindow < 0)
        {
            throw new IllegalArgumentException("Failures must not be negative");
        }

        String severity = "LOW";
        if (failuresInWindow >= BRUTE_FORCE_THRESHOLD * HIGH_MULTIPLIER)
        {
            severity = "HIGH";
        }
        else if (failuresInWindow >= BRUTE_FORCE_THRESHOLD * MEDIUM_MULTIPLIER)
        {
            severity = "MEDIUM";
        }

        return severity;
    }


    /**
     * PURPOSE: Checks whether one IP failed against many different usernames
     *          (password spraying, MITRE ATT&CK T1110.003).
     * IMPORT:  ipEvents - all events from one IP
     * EXPORT:  true if SPRAY_MIN_USERNAMES or more different usernames failed
     * throws IllegalArgumentException if ipEvents is null
     */
    public static boolean isPasswordSpray(ArrayList<LoginEvent> ipEvents)
    {
        checkEvents(ipEvents);
        HashSet<String> usernames = new HashSet<String>();

        for (LoginEvent event : ipEvents)
        {
            if (event.isFailed())
            {
                usernames.add(event.getUsername());
            }
        }

        return usernames.size() >= SPRAY_MIN_USERNAMES;
    }


    /**
     * PURPOSE: Turns the failed events into a list of times in seconds.
     *          auth.log has no year, so if time jumps back by more than half
     *          a year (e.g. Dec 31 -> Jan 1) a year is added.
     * IMPORT:  ipEvents - all events from one IP, in file order
     * EXPORT:  ArrayList<Long> of failure times in seconds, in order
     */
    private static ArrayList<Long> getFailureTimes(ArrayList<LoginEvent> ipEvents)
    {
        ArrayList<Long> times = new ArrayList<Long>();
        long yearOffset = 0;
        long previous = -1;

        for (LoginEvent event : ipEvents)
        {
            if (event.isFailed())
            {
                long time = toSeconds(event.getTimestamp()) + yearOffset;
                if (previous != -1 && previous - time > SECONDS_PER_YEAR / 2)
                {
                    yearOffset += SECONDS_PER_YEAR;
                    time += SECONDS_PER_YEAR;
                }
                times.add(time);
                previous = time;
            }
        }

        return times;
    }


    /**
     * PURPOSE: Converts an auth.log timestamp such as "Dec 15 23:40:12"
     *          into seconds since the start of the year.
     * IMPORT:  timestamp - the timestamp text from a LoginEvent
     * EXPORT:  long seconds since 1 January 00:00:00
     * throws IllegalArgumentException if the timestamp is not in that format
     */
    private static long toSeconds(String timestamp)
    {
        String[] parts = timestamp.trim().split("\\s+");
        if (parts.length != 3 || parts[0].length() != 3 || MONTHS.indexOf(parts[0]) < 0)
        {
            throw new IllegalArgumentException("Unrecognised timestamp: " + timestamp);
        }

        int month = MONTHS.indexOf(parts[0]) / 3;
        int day = Integer.parseInt(parts[1]);
        String[] clock = parts[2].split(":");
        int hours = Integer.parseInt(clock[0]);
        int minutes = Integer.parseInt(clock[1]);
        int seconds = Integer.parseInt(clock[2]);

        return (DAYS_BEFORE_MONTH[month] + day - 1) * SECONDS_PER_DAY
               + hours * 3600L + minutes * 60L + seconds;
    }


    /**
     * PURPOSE: Rejects a null event list.
     * IMPORT:  ipEvents - the list to check
     * EXPORT:  none
     * throws IllegalArgumentException if ipEvents is null
     */
    private static void checkEvents(ArrayList<LoginEvent> ipEvents)
    {
        if (ipEvents == null)
        {
            throw new IllegalArgumentException("Events must not be null");
        }
    }
}