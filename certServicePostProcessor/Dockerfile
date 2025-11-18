FROM openjdk:11.0.12-jdk-slim-bullseye

ARG VERSION=${version}

RUN groupadd onap && useradd -g onap postProcessor

RUN chown -R postProcessor:onap /var/log

USER postProcessor:onap

COPY target/oom-certservice-post-processor-${VERSION}.jar /opt/onap/oom/cert-service/post-processor/oom-certservice-post-processor.jar

#Run as root allow to manage certificates provided by other containers. It should be change in future
USER root

ENTRYPOINT ["java","-jar","/opt/onap/oom/cert-service/post-processor/oom-certservice-post-processor.jar"]
