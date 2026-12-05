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

入力したドメイン名が属するゾーンの委任先ネームサーバーが、権威を持って NS レコードを返さない場合 (REFUSED や SERVFAIL、無応答、ネームサーバーのアドレスを引けない場合、権威を持たない応答 (AA フラグなし) の場合など) は「警告」とします。中断や上限による未確認の場合は対象外です。ネームサーバーのドメイン名が有効でも、DNS 事業者側でゾーンが削除されたまま委任が残っていると、第三者が同じ名前のゾーンを作成して名前解決の結果を乗っ取れる可能性があるためです。一時的な通信障害でも同じ判定になるため、再度検査して確認してください。応答の内容がゾーンの NS レコードなし (NODATA) の場合は対象外です。結果の `zone` には、判定 (`severity`) と理由 (`reason`: `ZONE_LAME`) が付きます。

危険・警告の場合は、参照の種類と理由に応じた対処 (NS レコードや CNAME レコードから参照を外す、参照先のドメイン名の更新を確認するなど) を表示します。

### サブドメインテイクオーバー

参照先の登録単位のドメイン名は存在するのに、CNAME レコードの参照先のドメイン名自体が NXDOMAIN となる場合は、CNAME レコードごとに次のように判定します (登録単位のドメイン名が NXDOMAIN の場合は、上のドメイン名単位の判定で示します)。

| 判定 | 条件 |
| --- | --- |
| 危険 | 参照先が、削除したリソースの名前を第三者が作り直せると知られているサービスの名前 (Microsoft Azure の `azurewebsites.net`・`cloudapp.net`・`blob.core.windows.net` など、AWS Elastic Beanstalk の `elasticbeanstalk.com`、Discourse の `trydiscourse.com`) |
| 警告 | 参照先が、入力したドメイン名とは別の登録単位のドメイン名に属する |
| 注意 | 参照先が、入力したドメイン名と同じ登録単位のドメイン名に属する |

対象のサービスは [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) の情報のうち、NXDOMAIN で判別できるものを参考にしています。

判定は DNS だけで行い、HTTP の応答内容は確認しません。そのため、存在しない名前にもワイルドカードで応答するサービス (Amazon S3、GitHub Pages、Heroku など) のリソースの放置は検出できません。また、調べる CNAME レコードは入力したドメイン名と `www.` 付きのドメイン名だけです。`shop.example.com` のような他のサブドメインは、そのドメイン名を入力して調べてください。

DNS 用語は [JPRS 用語辞典](https://jprs.jp/glossary/dic.html) および [RFC 9499: DNS Terminology](https://www.rfc-editor.org/rfc/rfc9499.html) を参考にしています。「登録単位のドメイン名」は、このツールで Public Suffix List に基づいて求めるドメイン名を指します。

## 起動

Node.js 18 以降が必要です。

```sh
npm install
npm start
```

既定では `127.0.0.1:3004` で HTTP を待ち受けます。変更する場合は `HOST` と `PORT` を指定します。RDAP の問い合わせを行わない場合は `RDAP_DISABLED=1` を指定します。

```sh
HOST=127.0.0.1 PORT=3004 RDAP_DISABLED=1 npm start
```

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

応答には、全体の判定 (`severity`)、ゾーンの情報 (`zone`)、集めた参照 (`references`。参照先が存在しない CNAME には `severity`、`reason`、`service` が付きます)、登録単位のドメイン名ごとの結果 (`domains`) が含まれます。エラーは `error` にコード (`INVALID_DOMAIN`、`RATE_LIMITED`、`BUSY` など) で返します。

## 制限

- 1 回の検査で送信する DNS メッセージは 1,000 件まで、調べる登録単位のドメイン名は 20 件まで、検査時間は 60 秒までです。上限に達した場合は結果が不完全であることを表示します。
- 問い合わせ先は公開のユニキャストアドレスに限ります。
- 1 クライアントあたり 1 分間に 6 回まで、同時に 1 件まで検査できます。サーバー全体では同時に 4 件までです。
- RDAP は bootstrap に登録された HTTPS の URL だけに問い合わせ、リダイレクトはたどりません。応答は 512 KiB まで、タイムアウトは 8 秒です。結果は 1 時間 (失敗は 1 分) キャッシュします。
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
