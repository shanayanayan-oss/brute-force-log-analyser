/**
 * LoginEvent
 * Stores the details of a single SSH login attempt read from auth.log.
 * Immutable: values are set once in the constructor and never changed.
 */
public class LoginEvent
{
    private String timestamp;
    private String ip;
    private String username;
    private boolean success;

    /**
     * Constructor.
     * @param timestamp when the attempt happened, e.g. "Dec 15 23:40:12"
     * @param ip        address the attempt came from
     * @param username  account that was tried
     * @param success   true if the login was accepted, false if it failed
     * @throws IllegalArgumentException if timestamp, ip or username is null or empty
     */
    public LoginEvent(String timestamp, String ip, String username, boolean success)
    {
        if (timestamp == null || timestamp.trim().isEmpty())
        {
            throw new IllegalArgumentException("Timestamp must not be null or empty");
        }
        if (ip == null || ip.trim().isEmpty())
        {
            throw new IllegalArgumentException("IP must not be null or empty");
        }
        if (username == null || username.trim().isEmpty())
        {
            throw new IllegalArgumentException("Username must not be null or empty");
        }

        this.timestamp = timestamp;
        this.ip = ip;
        this.username = username;
        this.success = success;
    }

    public String getTimestamp()
    {
        return timestamp;
    }

    public String getIp()
    {
        return ip;
    }

    public String getUsername()
    {
        return username;
    }

    public boolean isSuccess()
    {
        return success;
    }

    public boolean isFailed()
    {
        return !success;
    }

    @Override
    public String toString()
    {
        String result = "FAILED";
        if (success)
        {
            result = "ACCEPTED";
        }
        return timestamp + " | " + ip + " | " + username + " | " + result;
    }
}
