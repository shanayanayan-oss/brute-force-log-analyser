import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;

/**
 * ReportGenerator
 * PURPOSE: Turns the results from Analyser and DetectionRules into a report.
 *          The report can be printed in the terminal or saved as a Markdown
 *          (.md) file that displays as tables on GitHub.
 */
public class ReportGenerator
{
    private Analyser analyser;
    private String logName;
    private HashMap<String, ArrayList<LoginEvent>> eventsByIp;
    private HashMap<String, Integer> failureCounts;
    private ArrayList<String> flaggedIps;
    private LoginEvent[] successAlerts;


    /**
     * Constructor.
     * PURPOSE: Stores the Analyser, groups the events by IP for DetectionRules
     *          and works out which IPs belong in the report.
     * IMPORT:  pAnalyser - Analyser built from the same events
     *          pEvents   - all LoginEvent objects from LogParser.parse()
     *          pLogName  - name of the log file, shown in the report header
     * EXPORT:  none (builds the ReportGenerator)
     * throws IllegalArgumentException if any import is null, or pLogName is empty
     */
    public ReportGenerator(Analyser pAnalyser, LoginEvent[] pEvents, String pLogName)
    {
        if (pAnalyser == null)
        {
            throw new IllegalArgumentException("Analyser must not be null");
        }
        if (pEvents == null)
        {
            throw new IllegalArgumentException("Events must not be null");
        }
        if (pLogName == null || pLogName.trim().isEmpty())
        {
            throw new IllegalArgumentException("Log name must not be null or empty");
        }

        this.analyser = pAnalyser;
        this.logName = pLogName;
        this.eventsByIp = groupByIp(pEvents);
        this.failureCounts = pAnalyser.countFailuresPerIp();
        this.flaggedIps = findFlaggedIps();
        this.successAlerts = pAnalyser.detectSuccessAfterFailures();
    }


    /**
     * PURPOSE: Prints the plain-text report in the terminal.
     * IMPORT:  none
     * EXPORT:  none
     */
    public void printReport()
    {
        System.out.print(buildTextReport());
    }


    /**
     * PURPOSE: Saves the Markdown report to a file.
     * IMPORT:  pFileName - file to write, e.g. "report.md"
     * EXPORT:  none
     * throws IllegalArgumentException if pFileName is null or empty
     * throws IOException if the file cannot be written
     */
    public void saveMarkdown(String pFileName) throws IOException
    {
        if (pFileName == null || pFileName.trim().isEmpty())
        {
            throw new IllegalArgumentException("File name must not be null or empty");
        }

        try (PrintWriter writer = new PrintWriter(new FileWriter(pFileName, StandardCharsets.UTF_8)))
        {
            writer.print(buildMarkdownReport());
        }
    }


    /**
     * PURPOSE: Builds the plain-text version of the report.
     * IMPORT:  none
     * EXPORT:  String the full report text
     */
    public String buildTextReport()
    {
        StringBuilder sb = new StringBuilder();
        String nl = System.lineSeparator();

        sb.append("=== Brute-Force Report ===").append(nl);
        sb.append("Log file: ").append(logName).append(nl);
        sb.append("Total failed logins: ").append(String.format("%,d", analyser.getTotalFailed())).append(nl);
        sb.append("Suspicious IPs: ").append(flaggedIps.size()).append(nl);
        sb.append(nl);

        if (flaggedIps.isEmpty())
        {
            sb.append("No suspicious activity found.").append(nl);
        }
        else
        {
            for (int i = 0; i < flaggedIps.size(); i++)
            {
                String ip = flaggedIps.get(i);
                int peak = DetectionRules.getMaxFailuresInWindow(eventsByIp.get(ip));

                sb.append(i + 1).append(". ").append(String.format("%-16s", ip));
                sb.append(String.format("%5d", failureCounts.get(ip))).append(" failures");
                sb.append("  [").append(DetectionRules.getSeverity(peak)).append("]").append(nl);
                sb.append("   Peak: ").append(peak).append(" in ").append(DetectionRules.WINDOW_SECONDS).append("s");
                sb.append("  |  Flags: ").append(getFlags(ip)).append(nl);
                sb.append("   Users tried: ").append(String.join(", ", analyser.getUsernamesTried(ip))).append(nl);
            }
        }

        sb.append(nl);
        if (successAlerts.length == 0)
        {
            sb.append("No successful logins after repeated failures.").append(nl);
        }
        else
        {
            for (LoginEvent alert : successAlerts)
            {
                sb.append("[!] ALERT: ").append(alert.getIp()).append(" logged in successfully as \"");
                sb.append(alert.getUsername()).append("\" after ").append(countFailuresBefore(alert));
                sb.append(" failures (").append(alert.getTimestamp()).append(")").append(nl);
            }
        }

        return sb.toString();
    }


    /**
     * PURPOSE: Builds the Markdown version of the report, with tables.
     * IMPORT:  none
     * EXPORT:  String the full Markdown text
     */
    public String buildMarkdownReport()
    {
        StringBuilder sb = new StringBuilder();
        String generated = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));

        sb.append("# Brute-Force Report\n\n");
        sb.append("| | |\n|---|---|\n");
        sb.append("| Log file | `").append(logName).append("` |\n");
        sb.append("| Generated | ").append(generated).append(" |\n");
        sb.append("| Total failed logins | ").append(String.format("%,d", analyser.getTotalFailed())).append(" |\n");
        sb.append("| Suspicious IPs | ").append(flaggedIps.size()).append(" |\n");
        sb.append("| Successful logins after failures | ").append(successAlerts.length).append(" |\n\n");

        sb.append("## Suspicious IPs\n\n");
        if (flaggedIps.isEmpty())
        {
            sb.append("No suspicious activity found.\n\n");
        }
        else
        {
            sb.append("| # | IP | Failures | Peak in ").append(DetectionRules.WINDOW_SECONDS);
            sb.append("s | Severity | Flags | Users tried |\n");
            sb.append("|---|---|---|---|---|---|---|\n");

            for (int i = 0; i < flaggedIps.size(); i++)
            {
                String ip = flaggedIps.get(i);
                int peak = DetectionRules.getMaxFailuresInWindow(eventsByIp.get(ip));

                sb.append("| ").append(i + 1);
                sb.append(" | `").append(ip).append("`");
                sb.append(" | ").append(failureCounts.get(ip));
                sb.append(" | ").append(peak);
                sb.append(" | **").append(DetectionRules.getSeverity(peak)).append("**");
                sb.append(" | ").append(getFlags(ip));
                sb.append(" | ").append(String.join(", ", analyser.getUsernamesTried(ip)));
                sb.append(" |\n");
            }
            sb.append("\n");
        }

        sb.append("## Alerts\n\n");
        if (successAlerts.length == 0)
        {
            sb.append("No successful logins after repeated failures.\n\n");
        }
        else
        {
            for (LoginEvent alert : successAlerts)
            {
                sb.append("> **⚠️ ALERT:** `").append(alert.getIp()).append("` logged in successfully as **");
                sb.append(alert.getUsername()).append("** after ").append(countFailuresBefore(alert));
                sb.append(" failures (").append(alert.getTimestamp()).append(")\n\n");
            }
        }

        sb.append("## Detection rules\n\n");
        sb.append("- **Brute force** (MITRE ATT&CK T1110.001): ").append(DetectionRules.BRUTE_FORCE_THRESHOLD);
        sb.append("+ failures within ").append(DetectionRules.WINDOW_SECONDS).append(" seconds\n");
        sb.append("- **High volume**: ").append(DetectionRules.BRUTE_FORCE_THRESHOLD);
        sb.append("+ failures in total across the log\n");
        sb.append("- **Password spraying** (T1110.003): failures against ").append(DetectionRules.SPRAY_MIN_USERNAMES);
        sb.append("+ different usernames\n");
        sb.append("- **Severity**: HIGH at ").append(DetectionRules.BRUTE_FORCE_THRESHOLD * DetectionRules.HIGH_MULTIPLIER);
        sb.append("+ failures in the window, MEDIUM at ");
        sb.append(DetectionRules.BRUTE_FORCE_THRESHOLD * DetectionRules.MEDIUM_MULTIPLIER).append("+, otherwise LOW\n");

        return sb.toString();
    }


    /**
     * PURPOSE: Lists which rules an IP triggered.
     * IMPORT:  pIp - the IP to check
     * EXPORT:  String such as "Brute force, Password spray"
     */
    private String getFlags(String pIp)
    {
        ArrayList<LoginEvent> ipEvents = eventsByIp.get(pIp);
        ArrayList<String> flags = new ArrayList<String>();

        if (DetectionRules.isBruteForce(ipEvents))
        {
            flags.add("Brute force");
        }
        if (failureCounts.get(pIp) >= DetectionRules.BRUTE_FORCE_THRESHOLD)
        {
            flags.add("High volume");
        }
        if (DetectionRules.isPasswordSpray(ipEvents))
        {
            flags.add("Password spray");
        }

        return String.join(", ", flags);
    }


    /**
     * PURPOSE: Picks the IPs to report: any IP that triggered at least one
     *          rule, ordered by number of failures (most first).
     * IMPORT:  none
     * EXPORT:  ArrayList<String> of flagged IPs
     */
    private ArrayList<String> findFlaggedIps()
    {
        ArrayList<String> flagged = new ArrayList<String>();

        for (String ip : analyser.getSortedIps())
        {
            if (!getFlags(ip).isEmpty())
            {
                flagged.add(ip);
            }
        }

        return flagged;
    }


    /**
     * PURPOSE: Counts how many failures the same IP had before a given login.
     * IMPORT:  pAlert - the successful login event
     * EXPORT:  int number of failures before it
     */
    private int countFailuresBefore(LoginEvent pAlert)
    {
        int count = 0;
        boolean reached = false;

        for (LoginEvent event : eventsByIp.get(pAlert.getIp()))
        {
            if (event == pAlert)
            {
                reached = true;
            }
            if (!reached && event.isFailed())
            {
                count++;
            }
        }

        return count;
    }


    /**
     * PURPOSE: Groups the events into a hash table: IP -> that IP's events,
     *          in file order.
     * IMPORT:  pEvents - all events
     * EXPORT:  HashMap<String, ArrayList<LoginEvent>>
     */
    private static HashMap<String, ArrayList<LoginEvent>> groupByIp(LoginEvent[] pEvents)
    {
        HashMap<String, ArrayList<LoginEvent>> groups = new HashMap<String, ArrayList<LoginEvent>>();

        for (LoginEvent event : pEvents)
        {
            groups.computeIfAbsent(event.getIp(), k -> new ArrayList<LoginEvent>()).add(event);
        }

        return groups;
    }
}