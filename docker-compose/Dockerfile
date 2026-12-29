FROM debian:bookworm-slim

ENV SWA_SERVER_NAME=localhost \
    APACHE_CONFDIR=/etc/apache2 \
    APACHE_RUN_USER=www-data \
    APACHE_RUN_GROUP=www-data \
    APACHE_RUN_DIR=/var/run/apache2 \
    APACHE_PID_FILE=/var/run/apache2/apache2.pid \
    APACHE_LOCK_DIR=/var/lock/apache2 \
    APACHE_LOG_DIR=/var/log/apache2

RUN apt-get update \
 && apt-get install -y --no-install-recommends apache2 php libapache2-mod-php php-mbstring \
    composer unzip ca-certificates openssl \
 && rm -rf /var/lib/apt/lists/*

COPY apache.conf /etc/apache2/sites-available/swa.conf
COPY examples/fhem.conf.example /etc/apache2/swa-apps/10-fhem.conf
COPY examples/simplewebauth.conf.example /etc/apache2/swa-apps/20-simplewebauth.conf
COPY html/ /var/www/public/
COPY entrypoint.sh /usr/local/bin/swa-example-entrypoint
ADD https://github.com/tobiasfaust/SimpleWebAuth.git /opt/SimpleWebAuth/

RUN COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir=/opt/SimpleWebAuth install --no-dev --no-interaction --prefer-dist --no-scripts --no-plugins \
 && mkdir -p /opt/SimpleWebAuth/config/users /opt/SimpleWebAuth/audit /opt/SimpleWebAuth/tokens \
    /var/run/apache2 /var/lock/apache2 /etc/apache2/swa-certs \
 && chown -R www-data:www-data /opt/SimpleWebAuth/config \
 && chown www-data:www-data /opt/SimpleWebAuth/audit \
    /opt/SimpleWebAuth/tokens /var/run/apache2 /var/lock/apache2 /var/log/apache2 /etc/apache2/swa-certs \
 && chmod 700 /opt/SimpleWebAuth/config /opt/SimpleWebAuth/config/users /opt/SimpleWebAuth/audit /opt/SimpleWebAuth/tokens /etc/apache2/swa-certs \
 && chmod 755 /usr/local/bin/swa-example-entrypoint \
 && sed -i 's!^ErrorLog .*!ErrorLog /proc/self/fd/2!' /etc/apache2/apache2.conf \
 && echo 'ServerName ${SWA_SERVER_NAME}' >> /etc/apache2/apache2.conf \
 && a2dissite 000-default \
 && a2disconf other-vhosts-access-log \
 && a2enmod ssl rewrite headers proxy proxy_http \
 && a2ensite swa

USER www-data:www-data
VOLUME ["/opt/SimpleWebAuth/config"]
EXPOSE 443
HEALTHCHECK --interval=5s --timeout=5s --start-period=20s --retries=6 \
    CMD php -r '$context = stream_context_create(["http" => ["timeout" => 3], "ssl" => ["verify_peer" => false, "verify_peer_name" => false]]); exit(file_get_contents("https://127.0.0.1/", false, $context) === false ? 1 : 0);'
ENTRYPOINT ["/usr/local/bin/swa-example-entrypoint"]
CMD ["apache2", "-D", "FOREGROUND"]
