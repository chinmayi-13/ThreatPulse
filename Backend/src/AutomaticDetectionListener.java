import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.annotation.WebListener;

@WebListener
public class AutomaticDetectionListener implements ServletContextListener {
    private ScheduledExecutorService worker;

    @Override
    public void contextInitialized(ServletContextEvent event) {
        if ("false".equalsIgnoreCase(System.getenv("THREATPULSE_AUTO_DETECTION"))) {
            event.getServletContext().log("Automatic detection disabled.");
            return;
        }
        worker = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "ThreatPulse-automatic-detection");
            thread.setDaemon(true);
            return thread;
        });
        event.getServletContext().log("Automatic detection enabled: 30-second fixed delay.");
        worker.scheduleWithFixedDelay(() -> DetectionCycle.run(
            () -> DetectionServlet.runDetection(0),
            () -> MLDetectionServlet.runDetection(0),
            message -> event.getServletContext().log("Automatic detection | " + message)
        ), 10, 30, TimeUnit.SECONDS);
    }

    @Override
    public void contextDestroyed(ServletContextEvent event) {
        if (worker == null) return;
        worker.shutdownNow();
        try {
            if (!worker.awaitTermination(5, TimeUnit.SECONDS))
                event.getServletContext().log("Automatic detection worker still stopping.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
