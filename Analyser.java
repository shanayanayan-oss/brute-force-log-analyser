import java.util.ArrayList;
import java.util.HashMap;

public class Analyser
{
    /**
     * Constructor.
     * IMPORT: events    - all LoginEvent objects from LogParser.parse()
     *         threshold - number of failures at which an IP is suspicious (e.g. 10)
     * EXPORT: none (builds the Analyser)
     * throws IllegalArgumentException if events is null or threshold is less than 1
     */
    public Analyser(LoginEvent[] events, int threshold){

    }

    /**
     * Counts failed logins for every IP (hash table: IP -> count).
     * IMPORT: none (uses the stored events)
     * EXPORT: HashMap<String, Integer> mapping each IP to its number of failures
     */
    public HashMap<String, Integer> countFailuresPerIp(){
        return new HashMap<>();
    }

    

    /**
     * Counts all failed logins in the file.
     * IMPORT: none
     * EXPORT: int total number of failed attempts
     */
    public int getTotalFailed(){
        return 0;
    }

    /**
     * Sorts the IPs by number of failures, highest first.
     * IMPORT: none
     * EXPORT: String[] of IP addresses, most failures first
     */
    public String[] getSortedIps(){
        return new String[0];

    }

    /**
     * Finds the IPs whose failure count reaches the threshold.
     * IMPORT: none
     * EXPORT: String[] of suspicious IP addresses, most failures first
     *         (empty array if none)
     */
    public String[] getSuspiciousIps(){
        return new String[0];

    }

    /**
     * Lists the different usernames an IP tried.
     * IMPORT: ip - the IP address to look up
     * EXPORT: ArrayList<String> of distinct usernames (empty if the IP is unknown)
     * throws IllegalArgumentException if ip is null or empty
     */
    public ArrayList<String> getUsernamesTried(String ip){
        return new ArrayList<>();

    }
        

    /**
     * Finds successful logins that came after at least `threshold`
     * failures from the same IP (a possible successful attack).
     * IMPORT: none
     * EXPORT: LoginEvent[] of the suspicious successful logins, in file order
     *         (empty array if none)
     */
    public LoginEvent[] detectSuccessAfterFailures(){
        return new LoginEvent[0];

    }
}
