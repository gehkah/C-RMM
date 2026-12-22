# syntax=docker/dockerfile:1
# Targets:  rmm           = web server + dashboard worker
#           agent-builder = compiles the Windows agent for this installation and pushes it to the feed
#           android-builder = compiles and signs the Android app (optional, downloads the Android SDK)
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY server/Crmm.csproj server/
RUN dotnet restore server/Crmm.csproj
COPY server/ server/
RUN dotnet publish server/Crmm.csproj -c Release -o /out --no-restore \
 && rid=linux-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/') \
 && cp /out/runtimes/$rid/native/* /out/ \
 && find /out/runtimes -mindepth 1 -maxdepth 1 ! -name $rid -exec rm -rf {} +
RUN dotnet tool install --tool-path /opt/pwsh PowerShell --version 7.6.*

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS rmm
RUN apt-get update && apt-get install -y --no-install-recommends curl tzdata && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin rmm \
 && install -d -o rmm -g rmm -m 0750 /data /data/webroot
COPY --from=build /out /app/server
COPY --from=build /opt/pwsh /opt/pwsh
COPY webroot/ /app/templates/
COPY agents/linux/ /app/templates/Linux/
COPY agents/synology/ /app/templates/Synology/
COPY dashboard/ /app/dashboard/
COPY agents/windows/rustdesk/ /app/rustdesk/
RUN sed -i 's/\r$//' /app/dashboard/worker.sh /app/templates/Linux/*.sh /app/templates/Synology/*.sh && chmod 0755 /app/dashboard/worker.sh
ENV ASPNETCORE_URLS=http://+:8080 DOTNET_ROOT=/usr/share/dotnet HOME=/tmp \
    POWERSHELL_TELEMETRY_OPTOUT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
USER rmm
WORKDIR /app/server
EXPOSE 8080
# umask 077: rmm_master.key and rmm_api.token must never be readable by other users
CMD ["sh", "-c", "umask 077; exec dotnet Crmm.dll"]

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS agent-builder
WORKDIR /src
COPY agents/windows/ ./
# Restore once at build time, so the container works without access to nuget.org
RUN sed -i 's/\r$//' build.sh && chmod 0755 build.sh \
 && dotnet restore service/Service.csproj && dotnet restore kiosk/Kiosk.csproj && dotnet restore desktop-help/DesktopHelp.csproj && dotnet restore package/Package.csproj
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
CMD ["./build.sh"]

FROM eclipse-temurin:17-jdk-noble AS android-builder
ENV ANDROID_HOME=/opt/android-sdk
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip zip && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/tools.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip \
 && echo "2d2d50857e4eb553af5a6dc3ad507a17adf43d115264b1afc116f95c92e5e258  /tmp/tools.zip" | sha256sum -c - \
 && mkdir -p $ANDROID_HOME/cmdline-tools && unzip -q /tmp/tools.zip -d $ANDROID_HOME/cmdline-tools \
 && mv $ANDROID_HOME/cmdline-tools/cmdline-tools $ANDROID_HOME/cmdline-tools/latest && rm /tmp/tools.zip \
 && yes | $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager --licenses >/dev/null \
 && $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager "platforms;android-34" "build-tools;34.0.0" >/dev/null \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin rmm \
 && install -d -o rmm -g rmm -m 0700 /keys
COPY agents/android/ /src/
RUN sed -i 's/\r$//' /src/build.sh && chmod 0755 /src/build.sh
USER rmm
WORKDIR /src
CMD ["./build.sh"]
