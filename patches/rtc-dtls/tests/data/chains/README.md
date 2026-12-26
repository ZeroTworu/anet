Each file holds an end-entity certificate for `dtls.example` and then the root that signed it with
the scheme in the file's name. OpenSSL 4.1.1 made them, valid for 100 years:

```
openssl req -x509 -new -key root.key -sha256 -days 36500 -subj /CN=root \
    -addext basicConstraints=critical,CA:TRUE -out root.pem
openssl req -new -key leaf.key -subj /CN=leaf -out leaf.csr
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -sha256 -days 36500 -set_serial 2 \
    -extfile ext -out leaf.pem
```

`ext` holds `subjectAltName=DNS:dtls.example` and `basicConstraints=CA:FALSE`. For RSA-PSS both
signing commands take `-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1` too.
