# Download form

The website asks for name, email and profession before a download. This small program saves the answers on your own server.
It needs Python 3.9 or newer and nothing else.

## Set up (Linux server with nginx)
```sh
sudo mkdir -p /opt/gitprotector-site
sudo cp registrations.py /opt/gitprotector-site/
sudo cp gitprotector-registrations.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gitprotector-registrations
```
Add this inside the `server { ... }` block of the website, then run `sudo nginx -t && sudo systemctl reload nginx`:
```nginx
location = /api/register {
    proxy_pass http://127.0.0.1:8090;
    proxy_set_header X-Real-IP $remote_addr;
    client_max_body_size 4k;
}
```
The website must use **https**: the form sends personal data.

## See who downloaded
```sh
cd /opt/gitprotector-site
sudo python3 registrations.py export --db /var/lib/gitprotector/registrations.db > downloads.csv
sudo python3 registrations.py delete --db /var/lib/gitprotector/registrations.db someone@example.com
```
Never put the database or the CSV in the website folder or in git.

## Good to know
- If this program is down, the website still lets people download; that download is just not recorded.
- The files themselves stay public. Someone with the direct link can skip the form.
