FROM debian:bookworm-slim

ENV APACHE_CONFDIR=/etc/apache2 \
    APACHE_RUN_USER=www-data \
    APACHE_RUN_GROUP=www-data \
    APACHE_RUN_DIR=/var/run/apache2 \
    APACHE_PID_FILE=/var/run/apache2/apache2.pid \
    APACHE_LOCK_DIR=/var/lock/apache2 \
    APACHE_LOG_DIR=/var/log/apache2

RUN apt-get update \
 && apt-get install -y --no-install-recommends apache2 php libapache2-mod-php php-mbstring \
    composer unzip ca-certificates openssl whois \
 && rm -rf /var/lib/apt/lists/*

COPY apache.conf /etc/apache2/sites-available/swa.conf
ADD https://github.com/tobiasfaust/SimpleWebAuth.git /opt/SimpleWebAuth/

RUN COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir=/opt/SimpleWebAuth require 'phpmailer/phpmailer:^6.9' 'lbuchs/webauthn:^2.2' --no-interaction --prefer-dist --no-scripts --no-plugins \
 && mkdir -p /opt/SimpleWebAuth/config/users /opt/SimpleWebAuth/audit /opt/SimpleWebAuth/tokens \
    /var/run/apache2 /var/lock/apache2 \
 && umask 077 \
 && openssl rand -hex 32 > /opt/SimpleWebAuth/config/secret.key \
 && ts="$(date +%s)" \
 && pw_hash="$(mkpasswd --method=bcrypt --rounds=10 'password')" \
 && printf '{"id":"admin","email":"","updated_at":%s,"cookie_exp_seconds":3600,"last_cookie_created_at":0,"enabled":1,"swa_admin":true,"password_hash":"%s","last_pw_generated_at":%s}\n' "$ts" "$pw_hash" "$ts" > /opt/SimpleWebAuth/config/users/admin.json \
 && chown -R www-data:www-data /opt/SimpleWebAuth/config \
 && chown www-data:www-data /opt/SimpleWebAuth/audit \
    /opt/SimpleWebAuth/tokens /var/run/apache2 /var/lock/apache2 /var/log/apache2 \
 && chmod 700 /opt/SimpleWebAuth/config /opt/SimpleWebAuth/config/users /opt/SimpleWebAuth/audit /opt/SimpleWebAuth/tokens \
 && chmod 600 /opt/SimpleWebAuth/config/secret.key /opt/SimpleWebAuth/config/users/admin.json \
 && sed -i 's!^ErrorLog .*!ErrorLog /proc/self/fd/2!' /etc/apache2/apache2.conf \
 && echo 'ServerName localhost' >> /etc/apache2/apache2.conf \
 && a2dissite 000-default \
 && a2disconf other-vhosts-access-log \
 && a2enmod ssl rewrite headers \
 && a2ensite swa

USER www-data:www-data
VOLUME ["/opt/SimpleWebAuth/config"]
EXPOSE 443
CMD ["apache2", "-D", "FOREGROUND"]
