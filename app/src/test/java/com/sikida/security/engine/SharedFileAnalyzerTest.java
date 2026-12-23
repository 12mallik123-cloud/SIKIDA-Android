package com.sikida.security.engine;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.*;

public final class SharedFileAnalyzerTest {
    private final SharedFileAnalyzer analyzer = new SharedFileAnalyzer();

    @Test
    public void recognizesPngBySignatureAndComputesSha256() throws Exception {
        byte[] pngHeader = new byte[]{
                (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
        };
        SharedFileAnalyzer.Report report = analyzer.analyze(
                new ByteArrayInputStream(pngHeader), "photo.png", "image/png");

        assertEquals("PNG", report.getDetectedType());
        assertEquals(8L, report.getSizeBytes());
        assertEquals(64, report.getSha256().length());
        assertTrue(report.getSignals().isEmpty());
        assertEquals("NO LOCAL SIGNATURE ALERT", report.getReviewLevel());
    }

    @Test
    public void flagsActivePdfMarkersForReview() throws Exception {
        byte[] pdf = "%PDF-1.7\n/JavaScript /OpenAction".getBytes(StandardCharsets.US_ASCII);
        SharedFileAnalyzer.Report report = analyzer.analyze(
                new ByteArrayInputStream(pdf), "document.pdf", "application/pdf");

        assertEquals("PDF", report.getDetectedType());
        assertTrue(report.getReviewScore() >= 40);
        assertTrue(report.getSignals().size() >= 2);
    }

    @Test
    public void identifiesExecutableSignatureWithoutExecutingIt() throws Exception {
        byte[] executableHeader = new byte[]{0x4D, 0x5A, 0x00, 0x00};
        SharedFileAnalyzer.Report report = analyzer.analyze(
                new ByteArrayInputStream(executableHeader), "unknown.bin",
                "application/octet-stream");

        assertEquals("WINDOWS_EXECUTABLE", report.getDetectedType());
        assertEquals(75, report.getReviewScore());
    }

    @Test
    public void labelsZipAsContainerAndDoesNotClaimContentsWereInspected() throws Exception {
        byte[] zipHeader = new byte[]{0x50, 0x4B, 0x03, 0x04, 0x00};
        SharedFileAnalyzer.Report report = analyzer.analyze(
                new ByteArrayInputStream(zipHeader), "archive.zip", "application/zip");

        assertEquals("ZIP_CONTAINER", report.getDetectedType());
        assertTrue(report.getSignals().get(0).contains("did not extract"));
        assertTrue(report.getLimitation().contains("not proof of safety"));
    }

    @Test(expected = java.io.IOException.class)
    public void rejectsEmptyFile() throws Exception {
        analyzer.analyze(new ByteArrayInputStream(new byte[0]), "empty.png", "image/png");
    }
}
