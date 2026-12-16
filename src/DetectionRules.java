import java.util.ArrayList;

public class DetectionRules
{
    public static final int BRUTE_FORCE_THRESHOLD = 10;
    public static final int WINDOW_SECONDS = 60;
    public static final int SPRAY_MIN_USERNAMES = 5;

    /**
     * PURPOSE: Finds the highest number of failures from one IP inside any
     *          WINDOW_SECONDS time window (sliding window).
     * IMPORT:  ipEvents - all events from one IP, in file order
     * EXPORT:  int the most failures found in any window
     */
    public static int getMaxFailuresInWindow(ArrayList<LoginEvent> ipEvents)
    {
        return 0;
    }

    /**
     * PURPOSE: Decides whether an IP is brute forcing.
     * IMPORT:  ipEvents - all events from one IP, in file order
     * EXPORT:  true if the failures in any window reach BRUTE_FORCE_THRESHOLD
     */
    public static boolean isBruteForce(ArrayList<LoginEvent> ipEvents)
    {
        return false;
    }

    /**
     * PURPOSE: Rates how serious an attack is.
     * IMPORT:  failuresInWindow - most failures in any window
     * EXPORT:  "LOW", "MEDIUM" or "HIGH"
     */
    public static String getSeverity(int failuresInWindow)
    {
        return "LOW";
    }

    /**
     * PURPOSE: Checks whether one IP tried many different usernames.
     * IMPORT:  ipEvents - all events from one IP
     * EXPORT:  true if SPRAY_MIN_USERNAMES or more different usernames failed
     */
    public static boolean isPasswordSpray(ArrayList<LoginEvent> ipEvents)
    {
        return false;
    }
}