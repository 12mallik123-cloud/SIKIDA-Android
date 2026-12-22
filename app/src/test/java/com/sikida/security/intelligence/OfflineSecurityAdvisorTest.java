package com.sikida.security.intelligence;

import com.sikida.security.model.AppAssessment;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class OfflineSecurityAdvisorTest {
    private final OfflineSecurityAdvisor advisor = new OfflineSecurityAdvisor();

    @Test
    public void recommendsScreenLockWhenDeviceIsNotSecure() {
        OfflineSecurityAdvisor.Insight insight = advisor.analyze(
                12, Collections.emptyList(), false, "Check the Android security patch.");
        assertTrue(insight.getSummary().contains("secure screen lock"));
        assertTrue(insight.getRecommendations().get(0).contains("PIN"));
    }

    @Test
    public void prioritizesElevatedPermissionReview() {
        AppAssessment risky = new AppAssessment("Example", "example.package", 55,
                "ELEVATED REVIEW", Arrays.asList("SMS", "Location"));
        OfflineSecurityAdvisor.Insight insight = advisor.analyze(
                20, Collections.singletonList(risky), true, null);
        assertEquals(1, insight.getElevatedCount());
        assertTrue(insight.getSummary().contains("elevated"));
    }

    @Test
    public void givesNonAlarmistAdviceWhenNoSignalsFound() {
        OfflineSecurityAdvisor.Insight insight = advisor.analyze(
                18, Collections.emptyList(), true, null);
        assertTrue(insight.getSummary().contains("No selected sensitive permission"));
        assertTrue(insight.getRecommendations().get(0).contains("not proof"));
    }
}
