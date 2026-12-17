# syntax=docker/dockerfile:1

############################################################
# Стадия 1: сборка и тестирование (JDK 17 + Maven + libpcap + Xvfb)
############################################################
FROM maven:3.9-eclipse-temurin-17 AS build

# libpcap — для pcap4j; xvfb и библиотеки GTK/GL — для JavaFX-тестов без экрана
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap-dev xvfb xauth \
        libgtk-3-0 libgl1 libgl1-mesa-dri libxtst6 libxxf86vm1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Сначала только pom.xml: слой с зависимостями кэшируется, пока pom не меняется
COPY pom.xml .
RUN mvn -B -q dependency:go-offline

COPY src ./src

# Сборка + все тесты JUnit 5 (JavaFX-тестам нужен виртуальный дисплей).
# Если хотя бы один тест упадёт, сборка образа остановится.
RUN xvfb-run -a mvn -B package

############################################################
# Стадия 2: запуск тестов командой `docker run` (docker build --target test)
############################################################
FROM build AS test
# xvfb-run не должен быть PID 1 (иначе не получает сигнал готовности Xvfb), поэтому через sh -c
CMD ["sh", "-c", "xvfb-run -a mvn -B test"]

############################################################
# Стадия 3: итоговый образ — только JRE, fat JAR и средства показа экрана
############################################################
FROM eclipse-temurin:17-jre-jammy AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        xvfb x11vnc novnc websockify \
        libgtk-3-0 libgl1 libgl1-mesa-dri libxtst6 libxxf86vm1 \
        fonts-dejavu-core \
    && ln -s "$(ls /usr/lib/*-linux-gnu/libpcap.so.0.8)" /usr/lib/libpcap.so \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app/target/network-sniffer.jar /app/network-sniffer.jar
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

ENV DISPLAY=:99 \
    RESOLUTION=1280x800x24
# noVNC (окно приложения в браузере) и VNC
EXPOSE 6080 5900

# Аргументы `docker run <образ> <args>` передаются в приложение
ENTRYPOINT ["/app/entrypoint.sh"]
