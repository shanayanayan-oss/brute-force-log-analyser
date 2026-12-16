import java.util.ArrayList;
import java.util.HashMap;

/**
 * Analyser
 * PURPOSE: Analyses the LoginEvent objects from LogParser to find brute-force
 *          attackers. It counts failures per IP, sorts the IPs, flags the ones
 *          over a threshold, and finds successful logins that came after many
 *          failures (a possible successful attack).
 */
public class Analyser
{
    private LoginEvent[] events;
    private int threshold;

    /**
     * Constructor.
     * PURPOSE: Stores a copy of the events and the failure threshold so the
     *          other methods can analyse them.
     * IMPORT:  pEvents    - all LoginEvent objects from LogParser.parse()
     *          pThreshold - number of failures at which an IP is suspicious (e.g. 10)
     * EXPORT:  none (builds the Analyser)
     * throws IllegalArgumentException if pEvents is null or pThreshold is less than 1
     */
    public Analyser(LoginEvent[] pEvents, int pThreshold)
    {
        if (pEvents == null)
        {
            throw new IllegalArgumentException("Events must not be null");
        }
        if (pThreshold < 1)
        {
            throw new IllegalArgumentException("Threshold must be at least 1");
        }

        this.events = pEvents.clone();
        this.threshold = pThreshold;
    }


    
    /**
     * PURPOSE: Counts the failed logins for every IP using a hash table
     *          (IP -> number of failures).
     * IMPORT:  none (uses the stored events)
     * EXPORT:  HashMap<String, Integer> mapping each IP to its number of failures
     */
    public HashMap<String, Integer> countFailuresPerIp()
    {
        HashMap<String, Integer> counts = new HashMap<String, Integer>();

        for (LoginEvent event : events)
        {
            if (event.isFailed())
            {
                String ip = event.getIp();
                counts.put(ip, counts.getOrDefault(ip, 0) + 1);
            }
        }

        return counts;
    }


    /**
     * PURPOSE: Counts every failed login in the file, for the report summary.
     * IMPORT:  none
     * EXPORT:  int total number of failed attempts
     */
    public int getTotalFailed()
    {
        int total = 0;

        for (LoginEvent event : events)
        {
            if (event.isFailed())
            {
                total++;
            }
        }

        return total;
    }


    /**
     * PURPOSE: Sorts the IPs by number of failures, highest first - used insertion sort 
     *          
     * IMPORT:  none
     * EXPORT:  String[] of IP addresses, most failures first (empty array if there were no failures)
     *          
     */
    public String[] getSortedIps()
    {
        HashMap<String, Integer> counts = countFailuresPerIp();
        String[] ips = counts.keySet().toArray(new String[0]);

        for (int i = 1; i < ips.length; i++)
        {
            String key = ips[i];
            int keyCount = counts.get(key);
            int j = i - 1;

            while (j >= 0 && counts.get(ips[j]) < keyCount)
            {
                ips[j + 1] = ips[j];
                j--;
            }
            ips[j + 1] = key;
        }

        return ips;
    }



    /**
     * PURPOSE: Finds the IPs whose failure count reaches the threshold,
     *          so they can be flagged as attackers in the report.
     * IMPORT:  none
     * EXPORT:  String[] of suspicious IP addresses, most failures first
     *          (empty array if none)
     */
    public String[] getSuspiciousIps()
    {
        HashMap<String, Integer> counts = countFailuresPerIp();
        String[] sorted = getSortedIps();
        ArrayList<String> suspicious = new ArrayList<String>();

        for (String ip : sorted)
        {
            if (counts.get(ip) >= threshold)
            {
                suspicious.add(ip);
            }
        }

        return suspicious.toArray(new String[0]);
    }


    /**
     * PURPOSE: Lists the different usernames an IP tried, so the report can
     *          show "users tried: root, admin, test".
     * IMPORT:  pIp - the IP address to look up
     * EXPORT:  ArrayList<String> of distinct usernames, in the order first seen
     *          (empty if the IP is not in the log)
     * throws IllegalArgumentException if pIp is null or empty
     */
    public ArrayList<String> getUsernamesTried(String pIp)
    {
        if (pIp == null || pIp.trim().isEmpty())
        {
            throw new IllegalArgumentException("IP must not be null or empty");
        }

        ArrayList<String> usernames = new ArrayList<String>();

        for (LoginEvent event : events)
        {
            if (event.getIp().equals(pIp) && !usernames.contains(event.getUsername()))
            {
                usernames.add(event.getUsername());
            }
        }

        return usernames;
    }



    /**
     * PURPOSE: Finds successful logins that came after at least `threshold`
     *          failures from the same IP (a possible successful attack).
     *          Events are read in file order, so only failures that happened
     *          BEFORE the success are counted.
     * IMPORT:  none
     * EXPORT:  LoginEvent[] of the suspicious successful logins, in file order
     *          (empty array if none)
     */
    public LoginEvent[] detectSuccessAfterFailures()
    {
        HashMap<String, Integer> failuresSoFar = new HashMap<String, Integer>();
        ArrayList<LoginEvent> alerts = new ArrayList<LoginEvent>();

        for (LoginEvent event : events)
        {
            String ip = event.getIp();

            if (event.isFailed())
            {
                failuresSoFar.put(ip, failuresSoFar.getOrDefault(ip, 0) + 1);
            }
            else if (failuresSoFar.getOrDefault(ip, 0) >= threshold)
            {
                alerts.add(event);
            }
        }

        return alerts.toArray(new LoginEvent[0]);
    }

}