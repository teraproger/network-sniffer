# Network Sniffer — сетевой сниффер пакетов

Учебный проект по дисциплине «Проектирование и архитектура программного обеспечения»
(РТУ МИРЭА). Настольное приложение для macOS: захватывает IPv4-трафик с выбранного
сетевого интерфейса и показывает статистику во время захвата.

## Возможности

- выбор сетевого интерфейса, запуск и остановка захвата;
- IPv4-адреса источника и назначения, подсчёт пакетов и байт по каждому адресу, топ-N;
- распознавание TCP, UDP, ICMP, а также DNS и HTTP по портам (без анализа payload);
- статистика по протоколам и по времени (шаг 1 с);
- фильтр отображаемых строк по точному IP-адресу и протоколу (счётчики не меняются);
- таблицы, круговая диаграмма протоколов и график трафика за последние 60 с;
- экспорт накопленной статистики в CSV с временем формирования отчёта;
- предупреждение о законности мониторинга перед первым захватом.

## Требования

- macOS 12 или новее (Apple Silicon или Intel);
- JDK 17 или новее;
- Maven 3.9+ (для сборки).

## Структура проекта

```
network-sniffer/
├── pom.xml                              сборка Maven
├── README.md
└── src/
    ├── main/
    │   ├── java/ru/mirea/sniffer/
    │   │   ├── Launcher.java            точка входа (main)
    │   │   ├── model/                   PacketInfo, *Statistics, StatisticsSnapshot, TopMetric
    │   │   ├── capture/                 PacketCaptureService (Фасад + Наблюдатель),
    │   │   │                            PcapListenerAdapter (Адаптер), CaptureState (Состояние)
    │   │   ├── parser/                  PacketParser, ProtocolDetector и реализации (Стратегия)
    │   │   ├── stats/                   StatisticsService, FilterService
    │   │   ├── export/                  CsvExporter
    │   │   ├── controller/              CaptureController, CaptureView
    │   │   └── ui/                      MainApp, MainView, ChartPanel, ChartDataMapper, LegalWarning
    │   └── resources/                   styles.css, simplelogger.properties
    └── test/java/ru/mirea/sniffer/      модульные тесты (JUnit 5)
```

Применённые паттерны проектирования описаны в главе 8 документа с требованиями.

## Сборка

```bash
mvn clean package
```

Команда компилирует код, запускает тесты и собирает исполняемый fat JAR
`target/network-sniffer.jar` (плагин `maven-shade-plugin`, все зависимости внутри).
Сборка выполняется в каталог `target/`, исходники не затрагиваются.

Только тесты: `mvn test`.

## Тестирование

Модульные тесты (JUnit 5) лежат в `src/test/java`, интеграционные сценарии — в пакете
`ru.mirea.sniffer.integration`; описание сценариев — в разделе 9 документа с требованиями.
Тесты захвата обращаются к настоящей libpcap/Npcap и пропускаются, если библиотеки нет
(на Windows нужен Npcap). Отчёты: `target/surefire-reports`.

## Запуск

```bash
java -jar target/network-sniffer.jar
```

### Права доступа к захвату пакетов

macOS ограничивает доступ к устройствам `/dev/bpf*`. Если при выборе интерфейса
приложение сообщает об отсутствии доступа, запустите его с повышенными правами:

```bash
sudo java -jar target/network-sniffer.jar
```

или выдайте права на BPF-устройства на время сеанса:

```bash
sudo chmod o+rw /dev/bpf*
```

### Пример работы

1. Запустите приложение и выберите интерфейс (например, `en0`).
2. Нажмите «Запустить» и подтвердите предупреждение о законности мониторинга.
3. Откройте вкладки «IP-адреса», «Протоколы», «Время», «Графики» — данные обновляются раз в секунду.
4. Для просмотра одного узла введите его IP в поле фильтра и нажмите «Применить фильтр».
5. «Остановить» завершает захват, «Экспорт в CSV» сохраняет статистику в файл.

Формат CSV:

```
type,name,packets,bytes,report_time
ip,192.168.0.10,1520,1843200,2026-11-25 16:30:00
protocol,TCP,1210,1650000,2026-11-25 16:30:00
```

## Использованные сторонние библиотеки

| Библиотека | Версия | Назначение |
|---|---|---|
| [pcap4j-core](https://github.com/kaitoy/pcap4j) | 1.8.2 | Java-обёртка над libpcap, захват и разбор пакетов |
| pcap4j-packetfactory-static | 1.8.2 | Фабрика разбора пакетов для pcap4j |
| [JNA](https://github.com/java-native-access/jna) | 5.14.0 | Доступ к нативной libpcap (версия задана явно: в зависимости pcap4j 1.8.2 JNA 5.3.1 не поддерживает Apple Silicon) |
| [OpenJFX](https://openjfx.io) (`javafx-controls`) | 21.0.5 | Графический интерфейс, таблицы и графики |
| slf4j-simple | 1.7.36 | Журналирование, которое требуется pcap4j |
| JUnit Jupiter (только тесты) | 5.10.3 | Модульные тесты |

Плагины Maven: `maven-compiler-plugin`, `maven-surefire-plugin`, `maven-shade-plugin`.

## Ограничения учебной версии

Только IPv4, только macOS, статистика хранится в памяти в пределах сеанса,
DNS и HTTP определяются по портам. Подробности — в разделе 6 документа с требованиями.

## Docker

Сборка, тесты и запуск в чистом окружении Linux (многостадийный `Dockerfile`: `build` → `test` → `runtime`).
Все тесты JUnit 5 выполняются при сборке образа; в итоговом образе только JRE и `network-sniffer.jar`.

```bash
docker build --target runtime -t network-sniffer .          # сборка + тесты
docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN -p 6080:6080 network-sniffer
docker compose run --rm tests                               # только тесты в контейнере
docker compose up app                                       # запуск через compose
```

Приложение — JavaFX GUI, в контейнере оно работает на виртуальном экране (Xvfb); окно откройте в браузере:
<http://localhost:6080/vnc.html?autoconnect=true>. Для захвата пакетов нужны права `NET_RAW`/`NET_ADMIN`,
доступны интерфейсы контейнера (`eth0`, `lo`). Аргументы после имени образа передаются в приложение
(сейчас оно аргументов не использует).
