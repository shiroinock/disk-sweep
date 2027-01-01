# disk-sweep

AI エージェントと、それを承認する人のためのディスク整理ツールです。

[English](README.md)

よくあるクリーナーは、人が UI をクリックして使う前提で作られています。`disk-sweep` は、AI エージェント(Claude Code、Codex、MCP クライアントなど)が人と一緒に作業する前提で作っています。

- **すべて JSON で出力**:バイト数と、人が読みやすい表記の両方を返します。
- **ログインへの影響が分かる**:候補ごとに `login_risk` が付きます。ブラウザのプロファイル、Playwright や DevTools MCP のプロファイル、キーチェーンは、`Caches` の下にあっても保護します。
- **まだ役に立つかが分かる**:候補ごとに `outlook`(`keep` 残す・`delete` 消す・`ask` 人が決める)が付きます。わけと、消したあとに起きることを1行ずつ添えます。
- **起動中のアプリを考慮する**:起動中のアプリのキャッシュは削除せず、`blocked_running` として報告します。macOS では NSWorkspace のバンドル ID で判定します。
- **macOS の許可の窓を出さない**:macOS が守っている場所は、頼まれない限り、開かず、一覧もしません。[「測っていない」と報告します。](#macos-が守っている場所)
- **見えない部分を正直に報告する**:`overview` は、ボリュームの使用量と実際に計測できた量を比べます。読めなかった場所は、理由(Unix のパーミッションか、macOS のプライバシー保護(TCC)か)と、人にできることと一緒に一覧にします。エージェントにはパスワードを求めないよう指示しています。
- **計画してから適用する**:エージェントは計画ファイルを作るだけです。適用するときは、各項目を最新のルールで評価し直し、状態が変わったものは飛ばします。MCP サーバーは、`--allow-apply` を付けて起動しない限り削除できません。
- **2回目以降のスキャンが速い**:ディレクトリごとの合計をインデックスに保存します。macOS では FSEvents の履歴で変更のあったディレクトリだけをスキャンし直すので、ディスク全体のスキャンが約1分から数秒になります。ほかの OS では、更新時刻が変わっていないディレクトリのファイル確認を省きます。
- **複数ユーザーに対応**:`sudo` で `--all-users` を付けると、すべてのアカウントのホームを対象にします(macOS では `--include-protected` も要ります)。

## インストール

### エージェントに任せる

Claude Code や Codex など、シェルを使えるエージェントに次の文を貼り付けてください。

> `curl -fsSL https://raw.githubusercontent.com/shiroinock/disk-sweep/main/install.sh | sh -s -- --setup` で disk-sweep をインストールして、`disk-sweep doctor --human` の結果を教えて。

インストーラーは対話なし・sudo なしで動き、チェックサムを確認します。合うビルド済みバイナリがなければ `cargo install` に切り替え、最後に結果を1行の JSON で出力します。`--setup` を付けると、続けて `disk-sweep setup --yes` を実行します。

### エージェントへの組み込み

```sh
disk-sweep setup          # 試し実行。見つかったエージェントごとに、何を変えるかを表示
disk-sweep setup --yes    # 適用
disk-sweep doctor         # 確認。setup に --uninstall を付けると元に戻せます
```

Claude Code、Codex、Claude Desktop、Cursor に対応しています。設定ファイルは変更前に `*.disk-sweep-backup` としてバックアップします。

Claude Code のプラグインとしても入れられます(バイナリは別途インストールが必要です)。

```
/plugin install disk-sweep --marketplace shiroinock/disk-sweep
```

### Nix

```sh
nix run github:shiroinock/disk-sweep -- overview --human   # インストールせずに試す
nix profile install github:shiroinock/disk-sweep           # インストール
nix develop                                                 # cargo・clippy・rustfmt・rust-analyzer 入りの開発環境
```

対応システムは `aarch64-darwin`、`x86_64-linux`、`aarch64-linux` です。nixpkgs が `x86_64-darwin` のサポートを終了したため、Intel Mac ではリリースのバイナリを使ってください。Nix で入れた場合、`disk-sweep setup` は `/nix/store` のパスではなく、PATH 上のプロファイルのパスを設定に書き込みます。スキャンのインデックスの置き場所は `XDG_CACHE_HOME` で変えられます。

## 使い方

```sh
disk-sweep overview --depth 1 --human     # 容量の内訳と、計測できなかった場所
disk-sweep scan ~/Library --depth 2       # サイズのツリーと大きいファイル
disk-sweep overview --max-seconds 60      # そこで止める。`incomplete` の付いた合計は、少なくともその大きさ(インデックスには残さない)
disk-sweep candidates --human             # 既知のキャッシュ・ビルド成果物・VM イメージ・保護対象
disk-sweep projects ~/code --min-idle-days 30   # 放置されたプロジェクトの node_modules など
disk-sweep projects ~/code --merged-only        # ブランチがマージ済みの worktree だけ
disk-sweep projects ~/code --ask-host           # GitHub にも聞く(アーカイブ済みか、PR は終わったか)
disk-sweep plan --projects ~/code --project-merged-only --rule project:rust:target
disk-sweep plan --rule npm-cache --rule xcode-derived-data
disk-sweep apply --plan /tmp/disk-sweep-123.plan.json        # 試し実行(削除しない)
disk-sweep apply --plan /tmp/disk-sweep-123.plan.json --yes  # 削除する
```

`--merged-only` は、タスクごとに worktree を作る使い方に向いています。終わったと確かめられないもの(未コミットや未追跡のファイルがある、マージされていない、そのブランチでコミットしていない、detached HEAD、`develop` や `release/*` のような使い続けるブランチ、サブモジュールがある、git で追跡していないプロジェクト)は残し、理由を `excluded` に出します。Git LFS などのフィルタは動かさないので、対象のファイルに触った checkout は `filters_not_run` として残ります。見分けられるのはマージコミットだけなので、squash や rebase で取り込んだブランチは未マージとして扱います。手元の参照だけを見るため、先に `git fetch` してください。既定ブランチは `origin/HEAD` が指すものです。無ければすべて `unknown` として残るので、`git remote set-head origin -a` を実行してください。`assume-unchanged` や `skip-worktree` を付けたファイルがある checkout も `unknown` として残します。`apply` は削除の直前にもう一度確かめます。git 2.31 以降が必要です。

cargo がコンパイル中の `target` と、中のプログラムが動いている成果物のフォルダは `blocked_running` になります。`node_modules` を使う Node の開発サーバーのように、外にあるインタプリタが動かすプログラムは見分けられません。

### 残す・消す・人が決める

作り直せるものでも、明日また使うなら消す意味はありません。候補ごとに `outlook`(`verdict`・`why`・`if_deleted`)を付けます。CLI の JSON でも MCP でも同じ内容です。

| | `keep`(残す) | `delete`(消す) | `ask`(人が決める) |
|---|---|---|---|
| キャッシュ(npm・Go・uv など) | 30日以内に、中のファイルを読んだ・書いた・リンクした | 30日使っていない、または古い更新パッケージのような残り物 | 作り直せない、ログアウトするおそれがある、いつ使ったか分からない、一部が読めない、場所がシンボリックリンク、中に別のファイルシステムがマウントされている |
| ビルド成果物 | 使用中、未コミットや未 push の作業がある、PR が開いている、30日以内に使った | 未コミットも未 push も無く、さらに、マージ済み・アーカイブ済み・PR が終わった・30日使っていない、のどれか | 古いが、git の外にある、remote が無い、git やホストでは判断できない。または、一部が読めない、中に別のファイルシステムがマウントされている、中に Git リポジトリがある、中に Git が追跡しているか無視していないファイルがある |

- `plan` は、`--rule` も `--path` も付けなければ `delete` のものだけを入れます。キャッシュを `--rule` で選ぶと、`outlook` に関係なく入れます。`project:...` のルールは種類を絞るだけで、入るのはやはり `delete` のものだけです。`--path` は、名指ししたものをそのまま入れます(日数では落としません)。入れなかったものと理由は `excluded` に出します。起動中のアプリ・保護対象・ログインへの影響の確認は、`outlook` に関係なく今までどおりです。
- `apply` は `outlook` を計算し直し、`delete` でなくなったものを、わけを出して飛ばします。また使い始めたキャッシュ、新しい作業がある checkout、remote を外したもの、git で判断できなくなったものなどです。計画のあとで使ったビルド成果物と、計画のあとで何かが中へ移されたビルド成果物も、作業が終わっているかに関係なく飛ばします。
- 場所がシンボリックリンクのものと、中に別のファイルシステムがマウントされているものは、どう選んでも `apply` が飛ばします。測っていないものまで消えるためです。中に Git リポジトリ(`.git` のフォルダかファイル。CMake の `build/_deps` や SwiftPM の `.build/checkouts` など)があるビルド成果物も同じです。未コミットの作業があるかもしれないためで、要らないと分かっているなら手で消してください。
- `--path` で名指ししたものは、ほかの点では `outlook` に関係なく消します。ただし、計画のあとで未コミットや未 push の作業ができたとき、成果物の中の「Git が追跡しているか無視していないファイル」が計画のときと変わったとき、または git で判断できなくなったときは、わけを出して飛ばします。名指ししたときに既にあった作業では止まりません。
- `--min-idle-days` / `--project-min-idle-days` は、どのプロジェクトを見るかを選ぶものです。使っていないとみなす30日は、これより短くはなりません(大きい数を渡すと長くなります)。見るのは `idle_days`(プロジェクトが最後に変わってからの日数)です。ビルドの出力は、そのあとで使われていることがあります(`artifact_unused_days`)。使っていないとみなすかは、2つのうち小さいほうで決めます。
- `status.state` の `unblocked` は、ほかの状態(`blocked_running`・`protected`・`unreadable`)が見つからなかった、という意味だけです。削除してよいという意味ではなく、中に git リポジトリがあるときなど、`apply` が削除しないこともあります。削除してよいかは `verdict` で決まります。`summary` では、`by_outlook.delete` が削除をすすめる量です。`rebuildable_unblocked`(`candidates`)と `unblocked`(`projects`)には、残すものも入っています。
- 読み取りの時刻を記録しないファイルシステム(`noatime`)では、読むだけのキャッシュは使っていないように見えます。
- `projects` は `local_folders` も出します。remote が無く、30日間ファイルが変わっていないプロジェクトです。ほかに写しが無いかもしれないので、必ず `ask` とし、計画には入れられません。

`--ask-host`(`plan` では `--project-ask-host`)を付けると、リポジトリがアーカイブ済みか、ブランチの PR が開いている・マージ済み・閉じているのどれかを GitHub に聞きます。通信と [`gh`](https://cli.github.com) の認証を使うので、付けたときだけ動きます。聞く相手は github.com だけです。remote にはどんなホストでも書け、`gh` は保存済みのトークンをその一部に送りうるので、GitHub Enterprise を含むほかのホストには何も送らず、`unknown` とします。環境変数の `GH_ENTERPRISE_TOKEN` と `GITHUB_ENTERPRISE_TOKEN` は `gh` に渡しません。

PR は、ブランチの名前、追跡先の名前、同じコミットにある remote のブランチの名前で、push した先のリポジトリも含めて探します。開いているものがあれば、`develop` のようなブランチでも `keep` です。PR が終わったとみなすのは、checkout が PR の最後のコミットにあるときだけです。squash マージもこれで見分けられます。確かな答えが得られないとき(`gh` が無い、サインインや権限が無い、remote が github.com 以外にある、フォークで PR が別のリポジトリにあるかもしれない、remote の多すぎるブランチに同じコミットがある、など)は `unknown` とし、古いというだけでは `delete` にしません。`apply` は聞き直しません。同じコミットとブランチのままなら、計画のときの答えを使います。

### macOS が守っている場所

macOS は、決まったフォルダをプログラムが開くと「アクセスを許可しますか」と聞きます。その許しは、disk-sweep を動かした**アプリ**(ターミナルなど)に付きます。そのアプリの下で動くほかのもの(AI エージェントなど)も読めるようになります。そこで disk-sweep は、どのコマンドでも MCP でも、次の場所には名前が分かるところで止まります。

| | |
|---|---|
| 自分のフォルダ | `~/Desktop`、`~/Documents`、`~/Downloads`、iCloud Drive(`~/Library/Mobile Documents`)、`~/Library/CloudStorage`、`~/.Trash` |
| 写真・音楽・映像 | 写真・ミュージック・TV のライブラリ(`*.photoslibrary`、`*.musiclibrary`、`*.tvlibrary` など)、`~/Music`、`~/Movies` |
| ほかのアプリのデータ | `~/Library/Containers`、`~/Library/Group Containers`、`~/Library/Application Support` のうちブラウザなど一部のアプリ |
| 個人のデータ | 連絡先、通話の記録、カレンダー、リマインダー、メール、メッセージ、Safari、ホーム・ヘルス・時計のデータ、iPhone のバックアップ、TCC など |
| ディスク | `/Volumes` の下のすべて、ネットワークのディスク、Time Machine のバックアップ |
| ほかの利用者 | そのホーム |

一覧の全体とわけは [`guard.rs`](crates/sweep-core/src/guard.rs) にあります。書き方の違い、リンク、`/System/Volumes/Data` の下から見た同じ場所でも、同じように止まります。

- 触らなかった場所は `not_measured`(`count` と `places`)に入り、`--human` でも表示します。そのときの合計は「少なくとも」の値です(`summary.at_least`)。
- `scan ~/Documents` のように名指ししたときは、わけを出して断ります。
- ルールの対象がこの場所にあるもの(Docker Desktop のディスクイメージなど)も、候補には出さず、ここに出します。実際にあるかどうかは分かりません。計画に入っていても `apply` は飛ばします。中にこの場所を含むフォルダも消しません。
- リポジトリや git の設定がこの場所につながる checkout(worktree の元のリポジトリが `~/Documents` にあるなど)では、git に聞かず、状態を `unknown` とします。そのビルド成果物は、`--path` で名指ししても `apply` が消しません。
- 計画の適用に `--include-protected` が要るときは、`apply_command` に付けて出します。

それでも測りたいときは `--include-protected` を付けてください。MCP では `include_protected` で、人がはっきり頼んだときだけ使うよう、エージェントに指示しています。窓が出ることと、許しが付く相手に気を付けてください。macOS 27 は、一部の場所を、聞かずに断ります。ほかの OS にはこうした場所が無く、動きは変わりません。

MCP サーバーとスキルの登録は `disk-sweep setup --yes` で行えます。`disk-sweep skill` でスキルの中身を出力することもできます。

ルールの書き方と構成は [README.md](README.md) を参照してください。

## 開発への参加

このリポジトリのブランチから出た PR は、Claude Code がレビューします。直す指摘が無く CI も通れば、自動でマージされます。フォークからの PR は、人がレビューしてマージします。

## ライセンス

MIT OR Apache-2.0
