# ldh

**Manage your [LazyDroidHost](https://github.com/LazyDroidHost/lazy-droid-host) phone from the command line.** Add and
update websites, go back to an older version, and see statistics and logs. `ldh` also checks, packs and signs
[web apps](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/WEB-APPS.md).

## Install

`ldh` is one file. Download it from the [newest release](https://github.com/LazyDroidHost/ldh-cli/releases/latest):

| Computer | File |
| --- | --- |
| Mac with an Apple chip | `ldh-macos-arm64` |
| Mac with an Intel chip | `ldh-macos-amd64` |
| Linux | `ldh-linux-amd64`, or `ldh-linux-arm64` for a Raspberry Pi and the like |
| Windows | `ldh-windows-amd64.exe` |

**Check the download first.** Also download `SHA256SUMS.txt` from the same page, into the same folder. It has a checksum for
each file: a long line of letters and numbers that changes if anything in the file does. In that folder, run:

| Computer | Command |
| --- | --- |
| Mac | `shasum -a 256 --ignore-missing -c SHA256SUMS.txt` |
| Linux | `sha256sum --ignore-missing -c SHA256SUMS.txt` |
| Windows, in PowerShell | `Get-FileHash ldh-windows-amd64.exe` |

On macOS and Linux, it has to say `OK` after the name of your file. On Windows, compare the line yourself with the one in
`SHA256SUMS.txt`. Capital or small letters make no difference. If it doesn't match, delete the file and download it again.

On macOS and Linux, allow it to run, and put it where your shell finds it:

```sh
chmod +x ldh-macos-arm64
sudo mv ldh-macos-arm64 /usr/local/bin/ldh
```

If macOS says that it can't check the program, and the checksum was right, run `xattr -d com.apple.quarantine /usr/local/bin/ldh` once.

**To update,** replace the file. Your login stays. `ldh version` says which one you have.

## Connect

First, switch on the **admin page** in the app. It shows the address and a key. The app's
[admin guide](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/ADMIN.md) has the steps, also for a phone
that you want to reach from anywhere.

```sh
ldh login http://192.168.1.50:8089
ldh status
```

`ldh login` saves the key in a file that only your user can read.

**If Cloudflare Access is in front of the phone**, `ldh` notices it and asks for a service token too. The app's guide says
[how to make one](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/ADMIN.md#protect-it-with-cloudflare-access).
To enter another one later, for example because it has expired: `ldh login --access` and the phone's address.

### With HTTPS

If HTTPS is on for the admin page, use the address with `https`:

```sh
ldh login https://192.168.1.50:8489
```

If the phone has made its certificate itself, no other computer knows it. So `ldh` shows its fingerprint, a long line of
letters and numbers, and asks you to compare it with the one in the app, under **Connect > Admin page > HTTPS**. Until you
say yes, it sends nothing. After that, it only talks to a phone with this certificate. If the phone gets a new one, log in
again.

## Several phones

Give each phone a name when you connect to it. The newest one is in use: all commands are for that phone, until you
choose another one.

```sh
ldh login attic http://192.168.1.50:8089
ldh login office https://phone-admin.example.com
ldh phones
ldh use attic
ldh --phone office status
```

- `--phone` is only for this one command. The phone in use stays the same.
- A phone without a name goes by its address, such as `192.168.1.50:8089`. That's also the case for the phone you were
  connected to before `ldh` knew several. To give it a name: `ldh rename 192.168.1.50:8089 attic`.
- A name can have spaces and symbols. In the terminal, it then needs quotes: `ldh login "A8+ (local)" http://192.168.1.50:8089`.
- If the key of a phone has changed, `ldh login attic` asks for the new one. `ldh login attic <address>` is for a new address.
- `ldh logout` forgets the phone in use, and `ldh logout attic` that one.
- Before `ldh` removes or replaces something, it asks, and says on which phone.

## Make a web app

`ldh` checks and packs web apps, and signs them for your users. This needs no phone:

```sh
ldh new-key                                     # once
ldh pack build                                  # makes ldh-app.zip
ldh sign ldh-app.zip me/guestbook v1.0.0        # makes ldh-app.zip.sig
```

[Bring your own](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/BRING-YOUR-OWN.md) says if your project fits, and has a text for AI agents. The rules are in
[Making one](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/WEB-APPS.md#making-one).

## Commands

| Command | What it does |
| --- | --- |
| `ldh phones` | Shows the phones you are connected to, and which one is in use |
| `ldh use attic` | Chooses the phone that the commands are for |
| `ldh rename attic cellar` | Gives a phone another name |
| `ldh status` | Shows the phone and its websites |
| `ldh stop`, `ldh start` | Puts all websites to sleep, and wakes them up again. While they sleep, nobody can open them, but the phone still answers `ldh`. |
| `ldh show blog` | Shows one website, with its versions |
| `ldh add me/blog` | Adds a website and installs its newest release from GitHub |
| `ldh add git@git.example.com:me/blog.git` | Does the same from a [git server](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/GIT.md), if the phone has a login for it. With `branch=pages`, it takes another branch than `ldh` |
| `ldh install blog` | Installs the newest release now, and waits for it |
| `ldh check blog` | Only looks for a new release |
| `ldh rollback blog` | Goes back to the version before, or to the one you name |
| `ldh set blog port=8095 local-network=on` | Changes settings of a website |
| `ldh set blog position=1` | Moves a website to the top of the list |
| `ldh set blog name="My blog"` | Gives a website a name of its own. With `name=`, it has that of its repository again |
| `ldh set blog repo=me/new-name keep-data=on` | Takes a website from another repository. With `keep-data=on`, it's still the same web app, and keeps its data and settings. With `off`, it starts empty. Without it, `ldh` asks |
| `ldh remove blog` | Removes a website from the phone |
| `ldh stats`, `ldh stats blog` | Shows visits, errors, and what the app needs. Add `--range 7d`, `30d` or `12m` for more than 24 hours |
| `ldh clear-stats blog` | Deletes these numbers, for one website or without a name for all |
| `ldh logs`, `ldh logs blog` | Shows the log of the app, or of a website. Add `--errors`, `--no-bots`, `--lines 500`, or `--follow` to watch what happens |
| `ldh clear-log blog` | Deletes this log, or without a name that of the app |
| `ldh logs blog --output` | Shows what the program of a web app has printed |
| `ldh set blog runner=1` | Lets a new web app share a Runner with others |
| `ldh app-settings blog` | Shows what a web app wants to know, and your answers |
| `ldh app-settings blog SMTP_PORT=25 SMTP_PASSWORD` | Changes them. For a secret, give only its name, and `ldh` asks for it |
| `ldh set blog https=on certificate="Home"` | Encrypts the connections to a website on the local network. Needs a certificate on the phone |
| `ldh set blog allow-unsigned=on` | Also runs web apps that nobody has signed. [What that means](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/WEB-APPS.md#without-a-signature) |
| `ldh certificates` | Shows the certificates on the phone, who uses them, and when they expire. You add and replace them in the app |
| `ldh git-servers` | Shows the git servers on the phone, and the public keys that they have to know. You add them in the app |
| `ldh set blog git-server="Home" branch=pages` | Takes a website from a git server. `git-server=none` goes back to GitHub's releases |
| `ldh settings app-updates=automatic` | Shows or changes the settings of the app |
| `ldh token` | Enters a new tunnel token |
| `ldh backup phone.json`, `ldh restore phone.json` | Saves and restores the websites and settings |
| `ldh runners` | Shows the [Runners](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/WEB-APPS.md#what-a-runner-is), their versions, and the web apps in them |
| `ldh update` | Updates the app, and its Runners. On Android 11 and older, somebody has to do that on the phone |
| `ldh pack`, `ldh new-key`, `ldh sign` | For [making a web app](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/WEB-APPS.md#making-one). They need no phone |

A website is its repository, name, port or ID. `ldh help` has the rest. If the app on the phone is too old for a command, `ldh`
says so.

## In a script

- Set `LDH_URL` and `LDH_KEY` instead of a login, and for Cloudflare Access `LDH_ACCESS_ID` and `LDH_ACCESS_SECRET`.
  They come before the saved phones. If the phone has a certificate of its own, put its fingerprint in `LDH_CERTIFICATE`.
- For a script that only looks, such as `ldh status --json`, use the
  [read-only key](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/ADMIN.md#a-key-that-can-only-read). It can't change
  anything, and needs LazyDroidHost v1.2.0 or newer.
- To log in without a question about the certificate, give the fingerprint with `--certificate`.
- With saved phones, name the phone, for example `ldh --phone attic install blog`. Otherwise it's the one in use.
- Add `--json` to get the phone's answer as JSON.
- If something goes wrong, the exit code is 1.

For example, a release workflow can end with `ldh install blog`, so nobody waits 15 minutes for the phone to notice.

To write your own program, see the [API](https://github.com/LazyDroidHost/lazy-droid-host/blob/main/docs/API.md).

## Contributing

Bug reports, fixes and ideas are welcome. You need only [Go](https://go.dev):

```sh
gofmt -l . && go vet ./... && go test ./... && go build -o ldh .
```

**The rules for web apps are in the app too.** `testdata/web-app-examples.json` has examples that both have to accept or
refuse. Change it in both repositories.

**Releases (maintainers):** push a version tag, such as `v1.1.0-rc.1` for a test version, or `v1.1.0` for a full release. The workflow
builds the files above and publishes them with their checksums. The versions are apart from those of the app. Don't rename
the files: scripts download them.

## License

[BSD 3-Clause](LICENSE) © Joseph Baking
