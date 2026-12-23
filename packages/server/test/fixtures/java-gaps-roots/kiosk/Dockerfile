FROM maven:3.9 AS build
COPY . /src
RUN mvn -f /src/pom.xml package

FROM tomcat:10.1
RUN rm -rf /usr/local/tomcat/webapps/*
COPY --from=build /src/target/kiosk-1.0.war \
  /usr/local/tomcat/webapps/ROOT.war