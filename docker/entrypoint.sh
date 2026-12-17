#!/bin/sh
# Запускает виртуальный экран, VNC/noVNC и приложение.
# Аргументы командной строки контейнера передаются приложению как есть.
set -e

Xvfb "$DISPLAY" -screen 0 "$RESOLUTION" -nolisten tcp &
sleep 1

x11vnc -display "$DISPLAY" -forever -shared -nopw -quiet -rfbport 5900 &
websockify --web=/usr/share/novnc 6080 localhost:5900 &

echo "Окно приложения: http://localhost:6080/vnc.html?autoconnect=true"

exec java -Dprism.order=sw -jar /app/network-sniffer.jar "$@"
