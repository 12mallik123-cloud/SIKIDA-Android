package com.sikida.security.engine;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class RiskScoringEngineTest {
    private final RiskScoringEngine engine = new RiskScoringEngine();

    @Test
    public void emptyPermissionsProduceNoReviewSignal() {
        RiskScoringEngine.Assessment result = engine.evaluate(Collections.emptyList());
        assertEquals(0, result.getScore());
        assertEquals("NO REVIEW SIGNAL", result.getLevel());
    }

    @Test
    public void oneCameraPermissionProducesLowReviewPriority() {
        RiskScoringEngine.Assessment result = engine.evaluate(
                Collections.singletonList("android.permission.CAMERA"));
        assertEquals(10, result.getScore());
        assertEquals("LOW REVIEW", result.getLevel());
    }

    @Test
    public void messagingPermissionReceivesHigherPriorityThanCameraAlone() {
        RiskScoringEngine.Assessment sms = engine.evaluate(
                Collections.singletonList("android.permission.READ_SMS"));
        RiskScoringEngine.Assessment camera = engine.evaluate(
                Collections.singletonList("android.permission.CAMERA"));

        assertTrue(sms.getScore() > camera.getScore());
        assertEquals("MODERATE REVIEW", sms.getLevel());
    }

    @Test
    public void combinedPermissionGroupsIncreaseReviewPriority() {
        RiskScoringEngine.Assessment result = engine.evaluate(Arrays.asList(
                "android.permission.READ_SMS",
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS"));

        assertEquals(63, result.getScore());
        assertEquals("ELEVATED REVIEW", result.getLevel());
    }
}
