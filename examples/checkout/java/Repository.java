package checkout;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.logging.Logger;

public class Repository {
    private static final Logger LOG = Logger.getLogger(Repository.class.getName());

    public boolean settle(Connection connection) {
        try {
            connection.commit();
            return true;
        } catch (Exception failure) {
            return false;
        }
    }

    public void shutdown(Connection connection) {
        try {
            connection.close();
        } catch (SQLException failure) {
            LOG.warning("Connection cleanup failed during repository shutdown");
        }
    }
}
