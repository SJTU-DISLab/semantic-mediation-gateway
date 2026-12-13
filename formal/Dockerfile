FROM hyperledger/besu:24.12.2

ARG TLAPLUS_VERSION=1.8.0
USER root
ADD https://github.com/tlaplus/tlaplus/releases/download/v${TLAPLUS_VERSION}/tla2tools.jar /opt/tla2tools.jar
RUN chmod 0444 /opt/tla2tools.jar

WORKDIR /work
ENTRYPOINT ["java", "-XX:+UseSerialGC", "-Xmx512m", "-cp", "/opt/tla2tools.jar", "tlc2.TLC"]
CMD ["-workers", "1", "-config", "ReservationFencing.cfg", "ReservationFencing.tla"]
