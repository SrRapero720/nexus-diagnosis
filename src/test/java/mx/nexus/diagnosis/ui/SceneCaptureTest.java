package mx.nexus.diagnosis.ui;

import javafx.scene.image.WritableImage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import javax.imageio.ImageIO;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class SceneCaptureTest {
    @TempDir Path directory;

    @Test
    void rgbaScreenshotDecodesWithAStandardPngReader() throws Exception {
        WritableImage source = new WritableImage(2, 2);
        source.getPixelWriter().setArgb(0, 0, 0xFF1738D2);
        source.getPixelWriter().setArgb(1, 0, 0x80FF0000);
        source.getPixelWriter().setArgb(0, 1, 0xFF000000);
        source.getPixelWriter().setArgb(1, 1, 0x00000000);
        Path target = directory.resolve("capture.png");
        SceneCapture.write(source, target);
        var decoded = ImageIO.read(target.toFile());
        assertNotNull(decoded);
        assertEquals(2, decoded.getWidth());
        assertEquals(2, decoded.getHeight());
        for (int y = 0; y < 2; y++) for (int x = 0; x < 2; x++)
            assertEquals(source.getPixelReader().getArgb(x, y), decoded.getRGB(x, y));
    }
}
