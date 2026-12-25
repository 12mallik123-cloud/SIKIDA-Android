package com.sikida.security.engine;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class ApkPermissionReviewTest {
    private final RiskScoringEngine engine = new RiskScoringEngine();

    @Test
    public void apkWithoutSelectedSensitivePermissionsHasNoReviewSignal() {
        RiskScoringEngine.Assessment result = engine.evaluate(
                Collections.singletonList("android.permission.INTERNET"));

        assertEquals(0, result.getScore());
        assertEquals("NO REVIEW SIGNAL", result.getLevel());
    }

    @Test
    public void apkRequestingSmsAccessIsFlaggedForReviewNotDeclaredMalware() {
        RiskScoringEngine.Assessment result = engine.evaluate(
                Collections.singletonList("android.permission.READ_SMS"));

        assertEquals(25, result.getScore());
        assertEquals("MODERATE REVIEW", result.getLevel());
    }

    @Test
    public void multipleRequestedPermissionGroupsIncreaseReviewPriority() {
        RiskScoringEngine.Assessment result = engine.evaluate(Arrays.asList(
                "android.permission.READ_SMS",
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS"));

        assertEquals(63, result.getScore());
        assertTrue(result.getScore() > 0);
    }
}
