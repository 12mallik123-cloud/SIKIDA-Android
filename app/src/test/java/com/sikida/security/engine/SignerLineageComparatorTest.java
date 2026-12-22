package com.sikida.security.engine;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;

public class SignerLineageComparatorTest {
    @Test
    public void missingInstalledPackageHasNoLocalBaseline() {
        assertEquals("NOT_INSTALLED",
                SignerLineageComparator.compare(
                        Collections.singletonList("apk-cert"),
                        Collections.emptyList(),
                        false));
    }

    @Test
    public void rotatedCertificateHistoryWithSharedAncestorMatches() {
        assertEquals("MATCH",
                SignerLineageComparator.compare(
                        Arrays.asList("old-cert", "new-cert"),
                        Arrays.asList("old-cert", "current-cert"),
                        true));
    }

    @Test
    public void differentCertificateLineagesDoNotMatch() {
        assertEquals("MISMATCH",
                SignerLineageComparator.compare(
                        Collections.singletonList("downloaded-cert"),
                        Collections.singletonList("installed-cert"),
                        true));
    }

    @Test
    public void missingCertificateMetadataIsUnavailable() {
        assertEquals("UNAVAILABLE",
                SignerLineageComparator.compare(
                        Collections.emptyList(),
                        Collections.singletonList("installed-cert"),
                        true));
    }
}
