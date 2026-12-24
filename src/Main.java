import java.io.IOException;

/**
 * Main
 * PURPOSE: Runs the program by connecting the other classes.
 * USAGE:   java Main <logfile> [report.md]
 */
public class Main
{
    public static void main(String[] args)
    {
        if (args.length < 1 || args.length > 2)
        {
            System.out.println("Usage: java Main <logfile> [report.md]");
        }
        else
        {
            try
            {
                // 1. LogParser: log file -> LoginEvent objects
                LoginEvent[] events = new LogParser(args[0]).parse();

                // 2. Analyser: counts, sorts and finds success-after-failure.
                //    It uses the same threshold as DetectionRules so they agree.
                Analyser analyser = new Analyser(events, DetectionRules.BRUTE_FORCE_THRESHOLD);

                // 3. ReportGenerator: asks Analyser for the numbers and
                //    DetectionRules to judge each IP
                ReportGenerator report = new ReportGenerator(analyser, events, args[0]);

                // 4. Always print to the terminal
                report.printReport();



                
                // 5. Save as Markdown only if a file name was given
                if (args.length == 2)
                {
                    report.saveMarkdown(args[1]);
                    System.out.println("Report saved to " + args[1]);
                }

                // 6. Show a popup for each IP that had a successful login after many failures
                AlertPopup.show(analyser.detectSuccessAfterFailures()); 


            }
            catch (IOException e)                // could not read or write a file
            {
                System.out.println("File error: " + e.getMessage());
            }
            catch (IllegalArgumentException e)   // bad value given to a class
            {
                System.out.println("Error: " + e.getMessage());
            }
        }
    }
}