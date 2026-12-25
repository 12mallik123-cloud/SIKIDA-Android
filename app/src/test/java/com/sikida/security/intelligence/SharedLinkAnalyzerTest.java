package com.sikida.security.intelligence;

import org.junit.Test;

import static org.junit.Assert.*;

public final class SharedLinkAnalyzerTest {
    private final SharedLinkAnalyzer analyzer = new SharedLinkAnalyzer();

    @Test
    public void identifiesUrlShortenerWithoutOpeningIt() {
        SharedLinkAnalyzer.Report report = analyzer.analyze("https://bit.ly/abc123");

        assertEquals("bit.ly", report.getHost());
        assertTrue(report.getReviewScore() > 0);
        assertTrue(report.getSignals().get(0).contains("shortening"));
        assertTrue(report.getLimitation().contains("did not open"));
    }

    @Test
    public void flagsHttpAndUserInfo() {
        SharedLinkAnalyzer.Report report = analyzer.analyze("http://trusted.example@evil.example/login");

        assertEquals("evil.example", report.getHost());
        assertTrue(report.getSignals().stream().anyMatch(s -> s.contains("user-info")));
        assertTrue(report.getSignals().stream().anyMatch(s -> s.contains("HTTP rather than HTTPS")));
    }

    @Test
    public void reportsNoLocalFlagsWithoutCallingTheUrlSafe() {
        SharedLinkAnalyzer.Report report = analyzer.analyze("https://example.com/");

        assertEquals("example.com", report.getHost());
        assertEquals("NO LOCAL URL FLAGS", report.getReviewLevel());
        assertTrue(report.getLimitation().contains("not proof of safety"));
    }

    @Test
    public void rejectsPlainTextWithoutAUrl() {
        SharedLinkAnalyzer.Report report = analyzer.analyze("Please open this when you have time.");

        assertEquals("INVALID LINK", report.getReviewLevel());
        assertEquals("", report.getUrl());
    }

    @Test
    public void addsHttpsForPlainDomainInput() {
        SharedLinkAnalyzer.Report report = analyzer.analyze("example.com/path");

        assertEquals("example.com", report.getHost());
        assertTrue(report.getUrl().startsWith("https://"));
    }
}
