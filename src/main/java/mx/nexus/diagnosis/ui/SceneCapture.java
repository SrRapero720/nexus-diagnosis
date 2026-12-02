package mx.nexus.diagnosis.ui;

import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.CRC32;
import java.util.zip.DeflaterOutputStream;

/** Escritor de PNG RGBA sin AWT, con los mismos píxeles que renderizó JavaFX. */
public final class SceneCapture {
    private SceneCapture() {}

    /** Escribe la imagen como PNG en la ruta indicada. */
    public static void write(WritableImage image, Path target) throws IOException {
        int width = (int) image.getWidth(), height = (int) image.getHeight();
        if (width < 1 || height < 1 || width > 32768 || height > 32768) throw new IOException("Invalid screenshot dimensions");
        PixelReader pixels = image.getPixelReader();
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (DeflaterOutputStream deflater = new DeflaterOutputStream(compressed)) {
            byte[] row = new byte[1 + width * 4];
            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {
                    int pixel = pixels.getArgb(x, y), offset = 1 + x * 4;
                    row[offset] = (byte) (pixel >>> 16);
                    row[offset + 1] = (byte) (pixel >>> 8);
                    row[offset + 2] = (byte) pixel;
                    row[offset + 3] = (byte) (pixel >>> 24);
                }
                deflater.write(row);
            }
        }
        Files.createDirectories(target.toAbsolutePath().getParent());
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(target))) {
            out.writeLong(0x89504E470D0A1A0AL);
            ByteArrayOutputStream header = new ByteArrayOutputStream(13);
            try (DataOutputStream fields = new DataOutputStream(header)) {
                fields.writeInt(width);
                fields.writeInt(height);
                fields.write(new byte[]{8, 6, 0, 0, 0});
            }
            chunk(out, "IHDR", header.toByteArray());
            chunk(out, "IDAT", compressed.toByteArray());
            chunk(out, "IEND", new byte[0]);
        }
    }

    private static void chunk(DataOutputStream out, String name, byte[] data) throws IOException {
        byte[] type = name.getBytes(StandardCharsets.US_ASCII);
        CRC32 checksum = new CRC32();
        checksum.update(type);
        checksum.update(data);
        out.writeInt(data.length);
        out.write(type);
        out.write(data);
        out.writeInt((int) checksum.getValue());
    }
}
