FROM alpine:3.20
RUN apk add --no-cache openssh busybox-extras \
 && ssh-keygen -A \
 && adduser -D admin && echo 'admin:Summer2024!' | chpasswd \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && mkdir -p /www && echo '<h1>victim web server</h1>' > /www/index.html
EXPOSE 22 80
CMD ["sh", "-c", "busybox-extras httpd -p 80 -h /www && exec /usr/sbin/sshd -D -e"]
