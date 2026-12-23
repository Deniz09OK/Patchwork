# Apache HTTP Server 2.4.49: vulnerable to CVE-2021-41773 on purpose.
# Local lab only (see ../../README.md). Never expose this image on a network.
#
# The base image is pinned by the digest of its multi-architecture index.
FROM httpd:2.4.49-alpine@sha256:5ab66b22a482ae8ddceece0f0228d294fcf53549376d0dd8e9c96b30e0ab8c48

# The build context is demo/targets/ (see compose.yaml): the page and jQuery are shared with nginx.
COPY apache/lab.conf /usr/local/apache2/conf/lab.conf
COPY shared/site/ /usr/local/apache2/htdocs/site/

# - lab.conf is normalized to LF (a Windows checkout may have converted it);
# - the default "Listen 80" is replaced by "Listen 8081", which lab.conf declares;
# - lab.conf is included at the end of httpd.conf. Nothing else of httpd.conf is changed:
#   the default "<Directory />" block with "Require all denied" stays, and no CGI module is loaded;
# - the default "It works!" page is removed, so that the site root shows a directory listing;
# - /.git/HEAD is a synthetic file, created here because a ".git" folder cannot be versioned.
RUN set -eu; \
    sed -i 's/\r$//' /usr/local/apache2/conf/lab.conf; \
    sed -i 's/^Listen 80$/#Listen 80/' /usr/local/apache2/conf/httpd.conf; \
    echo 'Include conf/lab.conf' >> /usr/local/apache2/conf/httpd.conf; \
    rm -f /usr/local/apache2/htdocs/index.html; \
    mkdir -p /usr/local/apache2/htdocs/.git; \
    printf 'ref: refs/heads/main\n' > /usr/local/apache2/htdocs/.git/HEAD; \
    find /usr/local/apache2/htdocs -type d -exec chmod 755 {} +; \
    find /usr/local/apache2/htdocs -type f -exec chmod 644 {} +
