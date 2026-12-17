package ru.mirea.sniffer.ui;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ru.mirea.sniffer.testutil.FxTestSupport.call;
import static ru.mirea.sniffer.testutil.FxTestSupport.closeAllDialogs;
import static ru.mirea.sniffer.testutil.FxTestSupport.run;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import javafx.application.Application;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import ru.mirea.sniffer.Launcher;
import ru.mirea.sniffer.testutil.FxTestSupport;

/** Корень композиции и точка входа. Реальный launch() не вызывается (один раз на JVM). */
class MainAppTest {

    @BeforeAll
    static void startToolkit() {
        FxTestSupport.init();
    }

    @AfterEach
    void closeDialogs() {
        closeAllDialogs();
    }

    // ---------- MainApp.start ----------
    @Test
    void startBuildsSceneAndShowsStage() {
        Stage stage = call(Stage::new);
        MainApp app = new MainApp();
        run(() -> app.start(stage));
        assertNotNull(call(stage::getScene));
        assertTrue(call(stage::isShowing));
        run(app::stop);
        run(stage::close);
    }

    @Test
    void startSetsWindowTitle() {
        Stage stage = call(Stage::new);
        MainApp app = new MainApp();
        run(() -> app.start(stage));
        assertEquals("Сетевой сниффер пакетов", call(stage::getTitle));
        run(app::stop);
        run(stage::close);
    }

    @Test
    void startCreatesSceneWithRootNode() {
        Stage stage = call(Stage::new);
        MainApp app = new MainApp();
        run(() -> app.start(stage));
        assertNotNull(call(() -> stage.getScene().getRoot()));
        run(app::stop);
        run(stage::close);
    }

    // ---------- MainApp.stop ----------
    @Test
    void stopWithoutStartIsHarmless() {
        assertDoesNotThrow(() -> new MainApp().stop());
    }

    @Test
    void stopCanBeCalledTwice() {
        Stage stage = call(Stage::new);
        MainApp app = new MainApp();
        run(() -> app.start(stage));
        assertDoesNotThrow(() -> {
            app.stop();
            app.stop();
        });
        run(stage::close);
    }

    @Test
    void mainAppIsJavaFxApplication() {
        assertTrue(Application.class.isAssignableFrom(MainApp.class));
    }

    @Test
    void mainAppHasStaticMain() throws Exception {
        Method m = MainApp.class.getMethod("main", String[].class);
        assertTrue(Modifier.isStatic(m.getModifiers()));
    }

    // ---------- Launcher ----------
    @Test
    void launcherHasPublicStaticMain() throws Exception {
        Method m = Launcher.class.getMethod("main", String[].class);
        assertTrue(Modifier.isStatic(m.getModifiers()) && Modifier.isPublic(m.getModifiers()));
    }

    @Test
    void launcherDoesNotExtendApplication() {
        assertTrue(!Application.class.isAssignableFrom(Launcher.class));
    }

    @Test
    void launcherIsFinalWithPrivateConstructor() throws Exception {
        assertTrue(Modifier.isFinal(Launcher.class.getModifiers()));
        Constructor<?> c = Launcher.class.getDeclaredConstructor();
        assertTrue(Modifier.isPrivate(c.getModifiers()));
    }

    @Test
    void launcherLivesInRootPackage() {
        assertEquals("ru.mirea.sniffer", Launcher.class.getPackageName());
    }

    @Test
    void launcherMainClassMatchesPomManifest() throws Exception {
        String pom = java.nio.file.Files.readString(java.nio.file.Path.of("pom.xml"));
        assertTrue(pom.contains("<main.class>" + Launcher.class.getName() + "</main.class>"));
    }
}
