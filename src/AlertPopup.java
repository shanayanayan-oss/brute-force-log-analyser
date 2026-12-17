import java.awt.GraphicsEnvironment;
import javax.swing.JDialog;
import javax.swing.JOptionPane;

/**
 * AlertPopup
 * PURPOSE: Shows a pop-up window when a login succeeded after many failures.
 */
public class AlertPopup
{
    /**
     * Shows a pop-up window with the given alerts.
     * @param alerts The login events to display in the pop-up.
     */
    public static void show(LoginEvent[] alerts)
    {
        // no alerts, or no screen (e.g. Ubuntu Server): do nothing
        if (alerts.length > 0 && !GraphicsEnvironment.isHeadless())
        {
            String message = "Possible successful brute-force attack!\n";
            for (LoginEvent alert : alerts)
            {
                message += "\n" + alert.getIp() + " logged in as "
                    + alert.getUsername() + " at " + alert.getTimestamp();
            }

            JOptionPane pane = new JOptionPane(message, JOptionPane.WARNING_MESSAGE);
            JDialog dialog = pane.createDialog("SECURITY ALERT");
            dialog.setAlwaysOnTop(true);   // don't hide behind the terminal
            dialog.setVisible(true);       // waits until you click OK
            dialog.dispose();
        }
    }
}