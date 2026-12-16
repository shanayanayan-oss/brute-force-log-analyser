import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LogParser
 * Reads a Linux auth.log file and converts each SSH login line
 * ("Failed password" or "Accepted password") into a LoginEvent object.
 *
 * Assumes LoginEvent has this constructor:
 *     LoginEvent(String timestamp, String ip, String username, boolean success)
 *
 * Example lines it understands:
 *   Dec 15 23:40:12 server sshd[2231]: Failed password for root from 185.220.101.4 port 52144 ssh2
 *   Dec 15 23:40:20 server sshd[2235]: Failed password for invalid user test from 185.220.101.4 port 52160 ssh2
 *   Dec 15 23:41:02 server sshd[2240]: Accepted password for shen from 192.168.1.10 port 50122 ssh2
 */
public class LogParser
{
    // Groups: 1 = timestamp, 2 = Failed/Accepted, 3 = username, 4 = IP address
    private static final Pattern LOGIN_PATTERN = Pattern.compile(
        "^(\\w{3}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+" +
        "(Failed|Accepted)\\s+password\\s+for\\s+(?:invalid user\\s+)?(\\S+)\\s+" +
        "from\\s+(\\S+)\\s+port\\s+\\d+");

    private String filePath;

    /**
     * Constructor.
     * @param filePath path to the auth.log file
     * @throws IllegalArgumentException if filePath is null or empty
     */
    public LogParser(String filePath)
    {
        if (filePath == null || filePath.trim().isEmpty())
        {
            throw new IllegalArgumentException("File path must not be null or empty");
        }
        this.filePath = filePath;
    }

    /**
     * Reads the whole file and returns one LoginEvent per SSH login line.
     * Lines that are not login attempts (or are malformed) are skipped.
     *
     * @return array of LoginEvent objects, in the same order as the file
     * @throws IOException if the file cannot be opened or read
     */
    public LoginEvent[] parse() throws IOException
    {
        ArrayList<LoginEvent> events = new ArrayList<LoginEvent>();

        try (BufferedReader reader = new BufferedReader(new FileReader(filePath)))
        {
            String line = reader.readLine();
            while (line != null)
            {
                LoginEvent event = parseLine(line);
                if (event != null)
                {
                    events.add(event);
                }
                line = reader.readLine();
            }
        }

        return events.toArray(new LoginEvent[0]);
    }

    /**
     * Converts a single log line into a LoginEvent.
     *
     * @param line one line from the log file
     * @return a LoginEvent, or null if the line is not a login attempt
     */
    private LoginEvent parseLine(String line)
    {
        LoginEvent result = null;

        if (line != null)
        {
            Matcher matcher = LOGIN_PATTERN.matcher(line);
            if (matcher.find())
            {
                String timestamp = matcher.group(1);
                boolean success = matcher.group(2).equals("Accepted");
                String username = matcher.group(3);
                String ip = matcher.group(4);

                result = new LoginEvent(timestamp, ip, username, success);
            }
        }

        return result;
    }
}
