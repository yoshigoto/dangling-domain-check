# DNS参照先の失効・放置チェッカー (dangling-domain-check)

NS レコードや CNAME レコードが参照するドメイン名が、失効して第三者に登録できる状態になっていないか、CNAME レコードが削除済みのクラウドサービスなどを参照したままになっていないかを調べる Web アプリです。

委任先のネームサーバーや CNAME レコードの参照先のドメイン名が失効したまま放置されていると、第三者がそのドメイン名を登録して、名前解決の結果を乗っ取ることができます。また、ドメイン名が有効でも、CNAME レコードの参照先のクラウドリソースが削除されたまま放置されていると、第三者が同じ名前のリソースを作成してサブドメインを乗っ取ることができます (サブドメインテイクオーバー)。このツールは、そうした「宙に浮いた参照」を見つけるためのものです。

## 調べる内容

入力した名前について、次の参照を集めます。

| 種類 | 内容 |
| --- | --- |
| 入力した名前 | 入力したドメイン名自体の登録単位のドメイン名 (有効期限などの確認用) |
| NS (親ゾーン側) | 入力したドメイン名が属するゾーンについて、親ゾーンの NS レコードに指定されたネームサーバー名 |
| NS (子ゾーン側) | ゾーンの権威サーバーが返す NS レコードに指定されたネームサーバー名 |
| CNAME | 入力したドメイン名の CNAME レコードの連鎖。入力したドメイン名がゾーン頂点なら `www.` 付きのドメイン名も調べます |

参照先のドメイン名は、[Public Suffix List](https://publicsuffix.org/) の ICANN セクションに基づいて登録単位のドメイン名にまとめます (例: `ns1.old-example.co.jp` → `old-example.co.jp`)。`github.io` などの私的なサフィックスは、レジストリでの登録単位ではないため使いません。

登録単位のドメイン名ごとに、次の 2 つを確認します。

- **DNS**: OS のリゾルバーを使わず、[dns-self-resolver](https://github.com/yoshigoto/dns-self-resolver) を使ってルートゾーンから委任をたどります。DNS の応答から、委任あり・存在しない (NXDOMAIN)・委任なし・委任先を確認できない場合を区別します。委任先を確認できない場合には、lame delegation のほか、一時的な通信障害なども含まれます。
- **RDAP**: [IANA の RDAP bootstrap](https://data.iana.org/rdap/dns.json) に登録されているレジストリでは、登録状態と有効期限を確認します。RDAP を提供していない TLD (.jp など) は DNS の結果だけで判定します。

## 判定

| 判定 | 条件 |
| --- | --- |
| 危険 | DNS で NXDOMAIN となり、RDAP でも登録がない、または RDAP で確認できない |
| 警告 | RDAP では登録があるのに NXDOMAIN (hold など)、委任なし、委任先を確認できない場合、RDAP の状態が redemption period・pending delete・hold、有効期限切れ、有効期限まで 30 日未満 |
| 注意 | DNS の問い合わせに失敗して状態を確認できない、DNS では委任があるのに RDAP で登録が見つからない |
| 正常 | 上記に当てはまらない |

NXDOMAIN は、登録されていても停止 (hold) などで DNS から除かれている場合にも返ります。判定は「登録できる可能性」を示すもので、実際に登録できるかどうかはレジストラで確認してください。

### ゾーンの委任先

入力したドメイン名が属するゾーンについて、親が列挙した NS 名ごとにゾーン頂点の NS を問い合わせます。1 つでも権威応答を確認できない場合 (REFUSED や SERVFAIL、無応答、ネームサーバーのアドレスを引けない場合、権威を持たない応答 (AA フラグなし) など) は「警告」とします。権威応答には NODATA や NXDOMAIN も含みますが、ゾーン自体が NXDOMAIN の場合も警告です。結果の `zone.nameserverChecks` は各 NS 名の `status` (`AUTHORITATIVE`、`NO_AUTHORITY`、`UNKNOWN`) と原因 `error` を示します。

各 NS 名につき最大 2 アドレス、全体で最大 6 アドレスと glue のない NS 名最大 4 件を確認します。成功しないままアドレスや名前の上限に達した場合、中断や DNS メッセージ上限に達した場合、およびルートや TLD のサーバーへの問い合わせに失敗して委任先に問い合わせていない場合は `UNKNOWN` とし、結果を不完全とします。1 アドレスでも権威応答があればその NS 名は `AUTHORITATIVE` です。すべてのアドレスの健全性を保証するものではありません。

ネームサーバーのドメイン名が有効でも、DNS 事業者側でゾーンが削除されたまま委任が残っていると、第三者が同じ名前のゾーンを作成して名前解決の結果を乗っ取れる可能性があります。一時的な通信障害でも同じ判定になるため、再度検査して確認してください。警告時は `zone` に `severity` と `reason: ZONE_LAME` が付きます。

危険・警告の場合は、参照の種類と理由に応じた対処 (NS レコードや CNAME レコードから参照を外す、参照先のドメイン名の更新を確認するなど) を表示します。

### サブドメインテイクオーバー

参照先の登録単位のドメイン名は存在するのに、CNAME レコードの参照先のドメイン名自体が NXDOMAIN となる場合は、CNAME レコードごとに次のように判定します (登録単位のドメイン名が NXDOMAIN の場合は、上のドメイン名単位の判定で示します)。

| 判定 | 条件 |
| --- | --- |
| 危険 | 参照先が、削除したリソースの名前を第三者が作り直せると知られているサービスの名前 (Microsoft Azure の `azurewebsites.net`・`cloudapp.net`・`blob.core.windows.net` など、AWS Elastic Beanstalk の `elasticbeanstalk.com`、Discourse の `trydiscourse.com`) |
| 警告 | 参照先が、入力したドメイン名とは別の登録単位のドメイン名に属する |
| 注意 | 参照先が、入力したドメイン名と同じ登録単位のドメイン名に属する |

対象のサービスは [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) の情報のうち、NXDOMAIN で判別できるものを参考にしています。

判定は DNS だけで行い、HTTP の応答内容は確認しません。そのため、存在しない名前にもワイルドカードで応答するサービス (Amazon S3、GitHub Pages、Heroku など) のリソースの放置は検出できません。また、既定で調べる CNAME レコードは入力したドメイン名と `www.` 付きのドメイン名だけです。他のサブドメインは、次の「サブドメインを調べる」を使うか、そのドメイン名を入力して調べてください。

管理者が HTTP 検査を有効にした場合は、既に見つかった CNAME の参照元ホスト名に HTTP/HTTPS の `HEAD /` を送り、応答コードだけを表示できます。応答本文は取得せず、サービス固有の判定やテイクオーバー可能性の判定は行いません。許可ドメイン内の名前だけが対象で、DNS 解決結果に非公開アドレスが含まれる場合は接続をブロックします。リダイレクトも追いません。この情報だけでリソースの取得可能性を判断しないでください。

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
npm install
npm start
```

既定では `127.0.0.1:3004` で HTTP を待ち受けます。変更する場合は `HOST` と `PORT` を指定します。RDAP の問い合わせを行わない場合は `RDAP_DISABLED=1` を指定します。サブドメイン検査を有効にする場合は `SUBDOMAIN_CHECK_ENABLED=1` を指定します。CT ログの問い合わせだけを無効にする場合は `CT_DISABLED=1` を指定します。

```sh
HOST=127.0.0.1 PORT=3004 SUBDOMAIN_CHECK_ENABLED=1 npm start
```

`SUBDOMAIN_CHECK_ENABLED` が未設定または `1` 以外の場合、`ct: true` と `subdomains` を指定した API リクエストは `403 SUBDOMAIN_CHECK_DISABLED` で拒否されます。ローカル利用では必要に応じて有効にし、外部に公開する場合は、対象ドメインの権限確認を行うなど運用に応じた制限を設けてください。

HTTP/HTTPS の応答状態を確認する場合は、`HTTP_CHECK_ENABLED=1` と、管理者が確認を許可する登録単位のドメイン名を `HTTP_CHECK_ALLOWED_DOMAINS` にカンマ区切りで指定します。例の `example.com` は、そのドメイン名と配下の名前だけを許可します。HTTP 検査を有効にして許可リストを設定しない場合、サーバーは起動しません。

```sh
HTTP_CHECK_ENABLED=1 HTTP_CHECK_ALLOWED_DOMAINS=example.com npm start
```

API では `http: true` を指定した場合だけ検査します。HTTP 検査は DNS/RDAP の重大度を変更せず、HTTP と HTTPS の応答コードを補足情報として返します。外部公開する場合は、許可リストに管理対象ドメインだけを設定し、必要に応じて認証もリバースプロキシ側で設定してください。

ブラウザーで `http://127.0.0.1:3004/` (英語版は `/en/`) にアクセスします。URL の `domain` パラメーターで調査対象を指定することもできます。

```text
http://127.0.0.1:3004/?domain=example.com
```

外部に公開する場合は、Node.js をループバックで待ち受けさせ、Nginx などのリバースプロキシで HTTPS を終端してください。FreeBSD 向けの rc.d スクリプトを `FreeBSD/rc.d/dangling_domain_check` に用意しています。

`/dangling-domain-check/` のようなサブパスで公開する場合は、ページと API の両方をそのパスの下でプロキシし、バックエンドに転送するときにサブパスを取り除いてください。たとえば、ブラウザーからの API リクエストは `/dangling-domain-check/api/check` となり、バックエンドでは `/api/check` として処理されます。バックエンドの既定ポートは `3004` です。

## API

```sh
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"domain":"example.com"}' http://127.0.0.1:3004/api/check
```

サブドメインを調べる場合は、`ct` に `true` を、調べる名前を直接指定する場合は、入力したドメイン名の下のホスト名の配列を `subdomains` に指定します (100 件まで)。HTTP/HTTPS の応答状態を確認する場合は `http` に `true` を指定します (サーバー設定と許可リストが必要です)。

```sh
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","ct":true,"subdomains":["shop.example.com"],"http":true}' http://127.0.0.1:3004/api/check
```

応答には、全体の判定 (`severity`)、ゾーンの情報 (`zone`)、集めた参照 (`references`。参照先が存在しない CNAME には `severity`、`reason`、`service` が付きます)、登録単位のドメイン名ごとの結果 (`domains`) が含まれます。サブドメインを調べた場合は、調べた名前の数、DNS 問い合わせに失敗した名前 (`failed`)、CT ログの取得状況 (`subdomains`) も含まれます。`http: true` の場合は、CNAME 参照元の HTTP/HTTPS 状態 (`httpChecks`) も含まれます。エラーは `error` にコード (`INVALID_DOMAIN`、`INVALID_SUBDOMAINS`、`SUBDOMAIN_CHECK_DISABLED`、`HTTP_CHECK_DISABLED`、`HTTP_CHECK_NOT_ALLOWED`、`RATE_LIMITED`、`BUSY` など) で返します。

## 制限

- 1 回の検査で送信する DNS メッセージは 1,000 件まで、調べる登録単位のドメイン名は 20 件まで、検査時間は 60 秒までです。サブドメインを調べる場合は、DNS メッセージが 2,500 件まで、登録単位のドメイン名が 50 件までです。上限に達した場合は結果が不完全であることを表示します。
- 問い合わせ先は公開のユニキャストアドレスに限ります。
- 1 クライアントあたり 1 分間に 6 回まで、同時に 1 件まで検査できます。サーバー全体では同時に 4 件までです。
- RDAP は bootstrap に登録された HTTPS の URL だけに問い合わせ、リダイレクトはたどりません。応答は 512 KiB まで、タイムアウトは 8 秒です。結果は 1 時間 (失敗は 1 分) キャッシュします。
- CT ログの検索は、1 つのサービスあたり 15 秒、応答は 8 MiB までで、リダイレクトはたどりません。結果は 1 時間 (失敗は 1 分) キャッシュします。
- HTTP 検査は許可ドメイン内で見つかった CNAME 参照元の名前に限り、最大 10 件を調べます。HTTP/HTTPS ごとに 4 秒で打ち切り、`HEAD /` の応答コードだけを取得します。本文は取得せず、リダイレクトをたどりません。DNS 解決結果を接続先に固定し、全アドレスが公開アドレスでなければ接続しません。
- API の JSON リクエスト本文は 32 KiB までです。
- このバージョンでは NS レコードと CNAME レコードだけを調べます。MX、SRV、SPF の `include:`、DMARC の報告先などは対象外です。
- 参照先のドメイン名の NS レコードがさらに別のドメイン名を参照している場合 (2 段目以降の参照) は調べません。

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
