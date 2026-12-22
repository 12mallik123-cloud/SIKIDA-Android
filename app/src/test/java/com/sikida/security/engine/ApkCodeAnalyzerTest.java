package com.sikida.security.engine;

import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ApkCodeAnalyzerTest {
    @Test
    public void recognizesMultidexFilesWithMultiDigitSuffixes() {
        assertTrue(ApkCodeAnalyzer.isDexEntry("classes.dex"));
        assertTrue(ApkCodeAnalyzer.isDexEntry("classes2.dex"));
        assertTrue(ApkCodeAnalyzer.isDexEntry("classes10.dex"));
    }

    @Test
    public void ignoresFilesThatAreNotDexEntries() {
        assertFalse(ApkCodeAnalyzer.isDexEntry("resources.arsc"));
        assertFalse(ApkCodeAnalyzer.isDexEntry("classes10.jar"));
    }

    @Test
    public void detectsDynamicCodeLoadingReference() {
        List<String> indicators = ApkCodeAnalyzer.findIndicators(
                "Ldalvik/system/DexClassLoader;");

        assertTrue(indicators.contains("Dynamic DEX class loading API"));
    }

    @Test
    public void detectsSensitiveApiReferencesWithoutCallingThemMalware() {
        List<String> indicators = ApkCodeAnalyzer.findIndicators(
                "Landroid/accessibilityservice/AccessibilityService;"
                        + "Landroid/media/projection/MediaProjectionManager;");

        assertTrue(indicators.contains("Accessibility service API"));
        assertTrue(indicators.contains("Screen capture projection API"));
    }

    @Test
    public void ordinaryDexTextWithoutSelectedIndicatorsHasNoMatches() {
        List<String> indicators = ApkCodeAnalyzer.findIndicators(
                "Lcom/example/CalculatorActivity;Ljava/lang/String;");

        assertTrue(indicators.isEmpty());
    }

    @Test
    public void scannerReturnsUniqueIndicatorNames() {
        List<String> indicators = ApkCodeAnalyzer.findIndicators(
                "DexClassLoader DexClassLoader PathClassLoader");

        assertTrue(indicators.size() == 2);
        assertFalse(indicators.isEmpty());
    }
}
