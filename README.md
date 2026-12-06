# DNS参照先の失効・放置チェッカー (dangling-domain-check)

NS・CNAME・MX・SPF・DMARC の各レコードが参照するドメイン名が、失効して第三者に登録できる状態になっていないか、CNAME レコードが削除済みのクラウドサービスなどを参照したままになっていないかを調べる Web アプリです。

委任先のネームサーバーや CNAME レコードの参照先のドメイン名が失効したまま放置されていると、第三者がそのドメイン名を登録して、名前解決の結果を乗っ取ることができます。また、ドメイン名が有効でも、CNAME レコードの参照先のクラウドリソースが削除されたまま放置されていると、第三者が同じ名前のリソースを作成してサブドメインを乗っ取ることができます (サブドメインテイクオーバー)。このツールは、そうした「宙に浮いた参照」を見つけるためのものです。

## 調べる内容

入力した名前について、次の参照を集めます。

| 種類 | 内容 |
| --- | --- |
| 入力した名前 | 入力したドメイン名自体の登録単位のドメイン名 (有効期限などの確認用) |
| NS (親ゾーン側) | 入力したドメイン名が属するゾーンについて、親ゾーンの NS レコードに指定されたネームサーバー名 |
| NS (子ゾーン側) | ゾーンの権威サーバーが返す NS レコードに指定されたネームサーバー名 |
| CNAME | 入力したドメイン名の CNAME レコードの連鎖。入力したドメイン名がゾーン頂点なら `www.` 付きのドメイン名も調べます |
| MX | 入力したドメイン名の MX レコードに指定されたメールサーバー名 (null MX `.` は除きます) |
| SPF | 入力したドメイン名の SPF レコード (TXT) の `include:`、`redirect=`、`a:`、`mx:`、`exists:`、`ptr:`、`exp=` に指定されたドメイン名。`include:` と `redirect=` は、参照先の SPF レコードを 10 回までたどります。マクロ (`%{i}` など) を含む指定は除きます |
| DMARC | `_dmarc.` + 入力したドメイン名 (と登録単位のドメイン名) の DMARC レコードの `rua` / `ruf` に指定された報告先のドメイン名 |
| NS (サブゾーンの委任) | 上記の名前を解決する途中で見つかった、登録単位のドメイン名より下のゾーン (`dev.example.com` など) への委任に指定されたネームサーバー名 |

参照先のドメイン名は、[Public Suffix List](https://publicsuffix.org/) の ICANN セクションに基づいて登録単位のドメイン名にまとめます (例: `ns1.old-example.co.jp` → `old-example.co.jp`)。`github.io` などの私的なサフィックスは、レジストリでの登録単位ではないため使いません。

登録単位のドメイン名ごとに、次の 2 つを確認します。

- **DNS**: OS のリゾルバーを使わず、[dns-self-resolver](https://github.com/yoshigoto/dns-self-resolver) を使ってルートゾーンから委任をたどります。DNS の応答から、委任あり・存在しない (NXDOMAIN)・委任なし・委任先を確認できない場合を区別します。委任先を確認できない場合には、lame delegation のほか、一時的な通信障害なども含まれます。
- **RDAP**: [IANA の RDAP bootstrap](https://data.iana.org/rdap/dns.json) に登録されているレジストリでは、登録状態と有効期限を確認します。RDAP 未対応・無効・取得失敗の場合は登録状態を「不明」とし、DNS から登録の有無や第三者による登録可否を推定しません。

## 判定

| 判定 | 条件 |
| --- | --- |
| 危険 | DNS で NXDOMAIN となり、RDAP でも登録がない |
| 警告 | NXDOMAIN だが登録状態が不明、RDAP では登録があるのに NXDOMAIN (hold など)、TLD が存在しない (ルートゾーンが NXDOMAIN を返す。登録はできませんが、タイプミスなどで名前解決できません)、委任なし、委任先を確認できない場合、RDAP の状態が redemption period・pending delete・hold、有効期限切れ、有効期限まで 30 日未満 |
| 注意 | DNS の問い合わせに失敗して状態を確認できない、DNS では委任があるのに RDAP で登録が見つからない |
| 正常 | 上記に当てはまらない |

NXDOMAIN は、登録されていても停止 (hold) などで DNS から除かれている場合にも返ります。判定は「登録できる可能性」を示すもので、実際に登録できるかどうかはレジストラで確認してください。

参照の危険度 (`severity`) と登録状態 (`domains[].registrationStatus`) は別項目です。登録状態は `REGISTERED` (RDAP で登録あり)、`NOT_REGISTERED` (RDAP で登録なし)、`UNKNOWN` (未対応・無効・取得失敗)、`NOT_APPLICABLE` (TLD が存在せず登録対象外) です。取得失敗の理由は `domains[].rdap.detail` に含まれます。

登録状態が不明なドメイン名や、上限により未検査のドメイン名がある場合は `registrationIncomplete: true` になります。RDAP の取得失敗は、検査全体の `incomplete` も `true` にします。RDAP 未対応・無効だけでは `incomplete` は変更せず、登録確認の未完了を `registrationIncomplete` で示します。DNS の委任が有効でも登録状態は不明のままで、「正常」は確認できた範囲で問題が見つからなかったことを意味し、安全性を保証しません。

### ゾーンの委任先

入力したドメイン名が属するゾーンの委任先ネームサーバーが、権威を持って NS レコードを返さない場合 (REFUSED や SERVFAIL、無応答、ネームサーバーのアドレスを引けない場合、権威を持たない応答 (AA フラグなし) の場合など) は「警告」とします。中断や上限による未確認の場合、およびルートや TLD のサーバーへの問い合わせに失敗して委任先に問い合わせていない場合は対象外です。ネームサーバーのドメイン名が有効でも、DNS 事業者側でゾーンが削除されたまま委任が残っていると、第三者が同じ名前のゾーンを作成して名前解決の結果を乗っ取れる可能性があるためです。一時的な通信障害でも同じ判定になるため、再度検査して確認してください。応答の内容がゾーンの NS レコードなし (NODATA) の場合は対象外です。結果の `zone` には、判定 (`severity`) と理由 (`reason`) が付きます。

さらに、委任先のネームサーバーを 1 台ずつ確認します (親ゾーン側の NS と、子ゾーン側の NS だけにある名前。1 ゾーンあたり 8 台まで)。複数の DNS 事業者を併用していて一部の事業者だけでゾーンを削除した場合など、一部のネームサーバーだけが権威を持って応答しない場合も、その事業者で第三者がゾーンを作成すると問い合わせの一部を乗っ取れるためです。

| 理由 (`reason`) | 判定 | 条件 |
| --- | --- | --- |
| `ZONE_LAME` | 警告 | どのネームサーバーも権威を持って応答しない |
| `ZONE_PARTIALLY_LAME` | 警告 | 一部のネームサーバーが REFUSED・SERVFAIL・NXDOMAIN や、権威を持たない応答を返す |
| `ZONE_NS_UNREACHABLE` | 注意 | 一部のネームサーバーが無応答、またはアドレスを解決できない (一時的な通信障害の可能性もあるため) |

ネームサーバーごとの結果は `zone.nameserverChecks` に含まれます (`status`: `OK`・`LAME`・`UNREACHABLE`・`NO_ADDRESS`・`UNKNOWN`)。
入力名のゾーンを調べる DNS 問い合わせが失敗した場合は結果を不完全とし、`zone.targetError` に理由を示します。親ゾーンまでしか委任をたどれないなど、入力名がゾーン頂点か確認できない場合、既定では `www.` 付きの名前を検査せず、`cnameChecks.skipped` に記録します。
親側の各 NS 名は、確認数の上限や中断などで調べられなかった場合も `UNKNOWN` として記録します。各 NS 名につき最大 2 アドレスを確認し、1 アドレスでも正常に応答すれば `OK` とします。上限までのアドレスがすべて失敗し、未確認のアドレスが残る場合は `UNKNOWN` です。`UNKNOWN` がある場合、結果は不完全になります。すべてのアドレスの健全性を保証するものではありません。

### サブゾーンの委任

入力したドメイン名や CNAME の参照先、「サブドメインを調べる」で調べた名前を解決する途中で、登録単位のドメイン名より下のゾーン (`dev.example.com` など) への委任が見つかった場合は、そのゾーンについても上と同じ方法でネームサーバーを 1 台ずつ確認し、同じ理由で判定します。サブゾーンを使わなくなった後に DNS 事業者側のゾーンだけを削除し、親ゾーンの委任 (NS レコード) が残っている状態は、サブドメインテイクオーバーの代表的な原因です。入力したドメイン名の登録単位の下のゾーンを優先して、1 回の検査で 20 件まで調べます。超えた分は不完全な結果として示します。結果は `delegations` に含まれます。サブゾーンの委任先のネームサーバー名は参照 (`NS_SUBZONE`) として集め、そのドメイン名の失効も調べます。

危険・警告の場合は、参照の種類と理由に応じた対処 (NS レコードや CNAME レコードから参照を外す、参照先のドメイン名の更新を確認するなど) を表示します。

### サブドメインテイクオーバー

参照先の登録単位のドメイン名は存在するのに、CNAME レコードの参照先のドメイン名自体が NXDOMAIN となる場合は、CNAME レコードごとに次のように判定します (登録単位のドメイン名が NXDOMAIN の場合は、上のドメイン名単位の判定で示します)。

| 判定 | 条件 |
| --- | --- |
| 警告 | 参照先が、既知のサービスの名前 (Microsoft Azure の `azurewebsites.net`・`cloudapp.net`・`blob.core.windows.net` など、AWS Elastic Beanstalk の `elasticbeanstalk.com`、Discourse の `trydiscourse.com`)。理由は `TAKEOVER_SERVICE` |
| 警告 | 参照先が、入力したドメイン名とは別の登録単位のドメイン名に属する |
| 注意 | 参照先が、入力したドメイン名と同じ登録単位のドメイン名に属する |

対象のサービスは [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) の情報を参考にしています。名前の一致と NXDOMAIN だけでは、誤記や未作成、リソースの削除、サービス側の名前の再利用防止を区別できません。要確認の参照として、管理者のサービス台帳と照合し、参照先やリソースの状態、名前の再利用可否を確認してください。

CNAME の連鎖が循環して名前解決できない場合も、設定異常として「警告」(理由 `CNAME_LOOP`) とします。循環自体はテイクオーバーの証拠ではありません。

DNS だけでは、存在しない名前にもワイルドカードで応答するサービス (Amazon S3、Bitbucket、GitHub Pages、Heroku など) のリソースの放置は検出できません。このうち一部のサービスは、次の HTTP 検査で要確認の候補を見つけられます。また、既定で調べる CNAME レコードは入力したドメイン名と `www.` 付きのドメイン名だけです。他のサブドメインは、次の「サブドメインを調べる」を使うか、そのドメイン名を入力して調べてください。

管理者が HTTP 検査を有効にした場合は、既に見つかった CNAME の参照元ホスト名に HTTP/HTTPS の `HEAD /` を送り、応答コードを表示できます。CNAME の連鎖の参照先が、次のサービスの名前である場合は、代わりに `GET /` を送って本文の先頭 64 KiB を読み、既知の定型句 (例: S3 の `The specified bucket does not exist`) との一致を調べます。一致した場合、4xx・5xx 応答なら「警告」、それ以外の応答なら「注意」(理由 `TAKEOVER_FINGERPRINT`) とします。既により重い判定があれば変更しません。通常のページに同じ文言が含まれる場合もあり、一致はリソースの不存在や第三者による名前の取得可否を証明しません。応答コードとサービス台帳を照合し、不要な参照だけを確認のうえ削除してください。本文は API の応答に含めません。

AWS S3 (`s3.amazonaws.com` と `s3-website-*` などのリージョン別の名前)、Agile CRM、Airee.ru、Anima、Bitbucket、Gemfury、Ghost、HatenaBlog、Help Juice、Help Scout、JetBrains YouTrack、Ngrok、Readme.io、Strikingly、Surge.sh、SurveySparrow、Uberflip、Uptimerobot、WordPress.com、Worksites

対象のサービスと本文は、can-i-take-over-xyz の [fingerprints.json](https://github.com/EdOverflow/can-i-take-over-xyz/blob/5bd4e12837911c8475486f1da922c9b9c706e632/fingerprints.json) の "Vulnerable" の情報を参考にしています。応答コードだけでは重大度を変更しません。応答コードだけで判別するサービスや、参照先の名前が決まっていないサービス (Pantheon、Read the Docs など) は対象外です。サービス側の仕様変更で本文が変わると検出できなくなるため、一致しないことは安全を意味しません。

許可ドメイン内の名前だけが対象で、DNS 解決結果に非公開アドレスが含まれる場合は接続をブロックします。リダイレクトは追わず、HTTPS では証明書を検証します。

### サブドメインを調べる

DNS には、ゾーン内の名前を一覧する方法がありません。そこで、画面の「サブドメインも調べる」(API では `ct`) を選ぶと、[Certificate Transparency](https://certificate.transparency.dev/) (CT) ログに記録された、入力したドメイン名の下の名前を集めて、それぞれの CNAME レコードを調べます。判定は、上の「サブドメインテイクオーバー」と同じです。

- 名前は、まず [crt.sh](https://crt.sh/) で検索し、失敗したら [Cert Spotter](https://sslmate.com/certspotter/) の API で代替します。応答形式が不正な場合も失敗として扱います。Cert Spotter は取得するページ数とサービス全体の待ち時間に上限があり、一部しか取得できなかった場合は不完全な結果として示します。
- 入力したドメイン名が外部のログ検索サービスに送信されるため、リクエストで指定した場合だけ使います。サブドメイン検査機能全体は既定で無効です。管理者が `SUBDOMAIN_CHECK_ENABLED=1` を指定した場合だけ、画面と API で利用できます。CT ログへの問い合わせだけを無効にする場合は `CT_DISABLED=1` を指定します。この場合も、API で直接指定した名前は検査できます。
- 調べる名前は 100 件までです。新しい証明書の名前を優先し、超えた分は不完全な結果として示します。ワイルドカード証明書は、基底の名前 (`*.dev.example.com` なら `dev.example.com`) を調べます。
- ゾーンの権威サーバーへ直接問い合わせるため、1 つの名前あたりの DNS メッセージは少なくて済みます。
- 証明書が発行されていない名前は見つかりません。ワイルドカードの CNAME レコードがあるゾーンでは、同じ参照が複数の名前で見つかります。
- 名前の一覧は API の `subdomains` で直接指定することもできます (CT ログの名前と合わせて調べます)。

DNS 用語は [JPRS 用語辞典](https://jprs.jp/glossary/dic.html) および [RFC 9499: DNS Terminology](https://www.rfc-editor.org/rfc/rfc9499.html) を参考にしています。「登録単位のドメイン名」は、このツールで Public Suffix List に基づいて求めるドメイン名を指します。

## 起動

Node.js 18 以降が必要です。

```sh
npm ci
npm start
```

`npm ci` は `package-lock.json` に記録されたバージョン (dns-self-resolver はコミットハッシュ) どおりに依存パッケージを導入します。`npm install` は lock を書き換えることがあるため、本番環境では使わないでください。依存パッケージを更新するときは、開発環境で `package.json` を変更して `npm install` を実行し、`package-lock.json` の差分 (dns-self-resolver の `resolved` のコミットハッシュなど) を確認してからコミットします。

既定では `127.0.0.1:3004` で HTTP を待ち受けます。変更する場合は `HOST` と `PORT` を指定します。RDAP の問い合わせを行わない場合は `RDAP_DISABLED=1` を指定します。サブドメイン検査を有効にする場合は `SUBDOMAIN_CHECK_ENABLED=1` を指定します。CT ログの問い合わせだけを無効にする場合は `CT_DISABLED=1` を指定します。

```sh
HOST=127.0.0.1 PORT=3004 SUBDOMAIN_CHECK_ENABLED=1 npm start
```

`SUBDOMAIN_CHECK_ENABLED` が未設定または `1` 以外の場合、`ct: true` と `subdomains` を指定した API リクエストは `403 SUBDOMAIN_CHECK_DISABLED` で拒否されます。ローカル利用では必要に応じて有効にし、外部に公開する場合は、対象ドメインの権限確認を行うなど運用に応じた制限を設けてください。

HTTP/HTTPS の応答状態を確認する場合は、`HTTP_CHECK_ENABLED=1` と、管理者が確認を許可する登録単位のドメイン名を `HTTP_CHECK_ALLOWED_DOMAINS` にカンマ区切りで指定します。例の `example.com` は、そのドメイン名と配下の名前だけを許可します。HTTP 検査を有効にして許可リストを設定しない場合、サーバーは起動しません。

```sh
HTTP_CHECK_ENABLED=1 HTTP_CHECK_ALLOWED_DOMAINS=example.com npm start
```

API では `http: true` を指定した場合だけ検査します。HTTP と HTTPS の応答コードと、対象サービスの本文の定型句への一致を返します。外部公開する場合は、許可リストに管理対象ドメインだけを設定し、必要に応じて認証もリバースプロキシ側で設定してください。

ブラウザーで `http://127.0.0.1:3004/` (英語版は `/en/`) にアクセスします。URL の `domain` パラメーターで調査対象を指定することもできます。

```text
http://127.0.0.1:3004/?domain=example.com
```

外部に公開する場合は、Node.js をループバックで待ち受けさせ、Nginx などのリバースプロキシで HTTPS を終端してください。

### FreeBSD (rc.d)

FreeBSD 向けの rc.d スクリプトを `FreeBSD/rc.d/dangling_domain_check` に用意しています。`/usr/local/etc/rc.d/` にコピーし、`/etc/rc.conf` (または `/etc/rc.conf.d/dangling_domain_check`) で有効にします。

```sh
cp FreeBSD/rc.d/dangling_domain_check /usr/local/etc/rc.d/
chmod 555 /usr/local/etc/rc.d/dangling_domain_check
sysrc dangling_domain_check_enable=YES
```

ポート番号などの環境変数は `dangling_domain_check_env` に空白区切りで指定します。rc.subr が、指定した環境変数を設定してから起動します。

```sh
sysrc dangling_domain_check_env="HOST=127.0.0.1 PORT=3004 SUBDOMAIN_CHECK_ENABLED=1"
service dangling_domain_check restart
```

| rc.conf の変数 | 既定値 | 内容 |
| --- | --- | --- |
| `dangling_domain_check_env` | (なし) | 起動時に設定する環境変数 (`PORT`、`HOST`、`RDAP_DISABLED` など) |
| `dangling_domain_check_chdir` | `/usr/local/www/dangling-domain-check` | アプリケーションのディレクトリ |
| `dangling_domain_check_node` | `/usr/local/bin/node` | Node.js の実行ファイル |
| `dangling_domain_check_log` | `/var/log/dangling_domain_check.log` | ログファイル |
| `dangling_domain_check_pidfile` | `/var/run/dangling_domain_check.pid` | PID ファイル |

`/dangling-domain-check/` のようなサブパスで公開する場合は、ページと API の両方をそのパスの下でプロキシし、バックエンドに転送するときにサブパスを取り除いてください。たとえば、ブラウザーからの API リクエストは `/dangling-domain-check/api/check` となり、バックエンドでは `/api/check` として処理されます。バックエンドの既定ポートは `3004` です。

## API

```sh
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"domain":"example.com"}' http://127.0.0.1:3004/api/check
```

入力には ICANN セクションに基づく登録単位を含む名前を指定してください。`com` や `co.jp` など登録単位を求められない名前は `400 INVALID_DOMAIN` で拒否します。存在しない TLD を含む名前も、登録単位を求められる場合は DNS で確認します。

サブドメインを調べる場合は、`ct` に `true` を、調べる名前を直接指定する場合は、入力したドメイン名の下のホスト名の配列を `subdomains` に指定します (100 件まで)。HTTP/HTTPS の応答状態を確認する場合は `http` に `true` を指定します (サーバー設定と許可リストが必要です)。

```sh
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","ct":true,"subdomains":["shop.example.com"],"http":true}' http://127.0.0.1:3004/api/check
```

応答には、全体の判定 (`severity`)、ゾーンの情報 (`zone`。ネームサーバーごとの確認結果 `nameserverChecks` を含みます)、入力した名前と既定の `www` の CNAME 連鎖の確認結果 (`cnameChecks`。失敗した名前と理由 `failed`、未検査の候補 `skipped` を含みます)、サブゾーンの委任の確認結果 (`delegations`)、MX / TXT レコードの取得に失敗した名前と SPF の上限に達したかどうか (`mail`)、集めた参照 (`references`。要確認の CNAME には `severity`、`reason`、該当する場合は `service` が付きます)、登録単位のドメイン名ごとの結果 (`domains`) が含まれます。サブドメインを調べた場合は、調べた名前の数、DNS 問い合わせに失敗した名前 (`failed`。各項目の `sources` に `REQUESTED` (API で指定) または `CT_LOG` と取得元の `provider` が入ります)、CT ログの取得状況 (`subdomains`) も含まれます。同じ名前が API 指定と CT ログの両方にあれば、`sources` に両方が入ります。`http: true` の場合は、CNAME 参照元の HTTP/HTTPS 状態 (`httpChecks`) も含まれます。対象サービスの `fingerprint.matched` は本文の一致で `true`、両方の本文を確認して不一致なら `false`、一致がなく片方以上の本文が未確認なら `null` です。一致時の `scheme` は、4xx・5xx 応答を優先します。エラーは `error` にコード (`INVALID_DOMAIN`、`INVALID_SUBDOMAINS`、`SUBDOMAIN_CHECK_DISABLED`、`HTTP_CHECK_DISABLED`、`HTTP_CHECK_NOT_ALLOWED`、`RATE_LIMITED`、`BUSY` など) で返します。

検査が時間切れで中断された場合、応答の `abortedAt` に中断時に実行していた処理段階 (`ZONE_LOOKUP`、`SUBDOMAIN_CHECKS`、`HTTP_CHECKS` など) が含まれます。

## 制限

- 1 回の検査で送信する DNS メッセージは 1,000 件まで、調べる登録単位のドメイン名は 30 件まで、検査時間は 60 秒までです。サブドメインを調べる場合は、DNS メッセージが 2,500 件まで、登録単位のドメイン名が 50 件までです。上限に達した場合は結果が不完全であることを表示します。
- 問い合わせ先は公開のユニキャストアドレスに限ります。
- 1 クライアントあたり 1 分間に 6 回まで、同時に 1 件まで検査できます。サーバー全体では同時に 4 件までです。
- RDAP は bootstrap に登録された HTTPS の URL だけに問い合わせ、リダイレクトはたどりません。応答は 512 KiB まで、タイムアウトは 8 秒です。結果は 1 時間 (失敗は 1 分) キャッシュします。
- CT ログの検索は、1 つのサービスあたり 15 秒、応答は 8 MiB までで、リダイレクトはたどりません。結果は 1 時間 (失敗は 1 分) キャッシュします。
- HTTP 検査は許可ドメイン内で見つかった CNAME 参照元の名前に限り、最大 10 件を調べます。HTTP/HTTPS ごとに 4 秒で打ち切り、`HEAD /` の応答コードを取得します。本文で判別できるサービスを参照している場合だけ `GET /` で本文の先頭 64 KiB を読みます。リダイレクトはたどりません。DNS 解決結果を接続先に固定し、全アドレスが公開アドレスでなければ接続しません。
- API の JSON リクエスト本文は 32 KiB までです。
- SPF の `include:` と `redirect=` は 10 回までたどります。上限に達した場合や、MX / TXT レコードを取得できなかった場合は結果が不完全であることを表示します。
- SRV レコードは、サービス名 (`_sip._tcp` など) を知らないと問い合わせられないため対象外です。
- A / AAAA レコードが、解放済みのクラウドの IP アドレス (Elastic IP など) を指したままになっている場合は、DNS の応答からは判別できないため対象外です。
- 参照先のドメイン名の NS レコードがさらに別のドメイン名を参照している場合 (2 段目以降の参照) は調べません。
- ネームサーバーを 1 台ずつ確認するのは、1 ゾーンあたり 8 台、1 台あたり 2 アドレス (IPv4 優先) までです。いずれかのアドレスが権威を持って応答すれば正常とします。

## テスト

```sh
npm test
```

テストは DNS と RDAP の応答を差し替えて実行するため、外部への通信は行いません。

## バージョン管理

このツールのバージョンは `package.json` の `version` で管理します。バージョン番号はセマンティックバージョニングに従い、更新時は次のコマンドで `package-lock.json` も同期します。

```sh
npm version patch --no-git-tag-version
```

変更内容に応じて `patch` の代わりに `minor` または `major` を指定します。このコマンドは Git のコミットやタグを作成しません。

## ライセンス

[MIT](LICENSE)
