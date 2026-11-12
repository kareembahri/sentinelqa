# Getting started

A beginner-friendly path from nothing installed to SentinelQA running on your computer.
The short version is in the [README quick start](../README.md#quick-start).

## Where SentinelQA lives

| Place | What it is | Address |
|---|---|---|
| Your computer | The working copy of the code | for example `C:\Users\<you>\Projects\sentinelqa` |
| GitHub | The public copy of the code | `https://github.com/kareembahri/sentinelqa` |
| Your browser (while running) | The dashboard | http://localhost:5173 (API documentation: http://localhost:8000/docs) |

"localhost" means *your own computer*. Nobody else can open it, which is what you want for a
tool that runs security tests.

## 1. Install the tools (one time)

1. **Git**: https://git-scm.com/downloads. Check with `git --version`.
2. **Docker Desktop**: https://www.docker.com/products/docker-desktop/. On Windows, accept the
   WSL 2 option during installation, then restart. Check with `docker --version`.
3. **Python 3.12** (only used to generate random secrets in step 3):
   https://www.python.org/downloads/ (tick "Add Python to PATH" on Windows).
4. **VS Code** (optional, to read and edit the code): https://code.visualstudio.com/

Node.js is not needed: the dashboard is built and run inside Docker.

## 2. Get the code

```powershell
mkdir $HOME\Projects
cd $HOME\Projects
git clone https://github.com/kareembahri/sentinelqa.git
cd sentinelqa
```

## 3. Create your secrets file

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Open `.env` (`code .env`) and replace each `CHANGE_ME` with its own generated value (run the
python line once per value). `.env` is never sent to GitHub.

## 4. Start SentinelQA and create your account

```powershell
docker compose up -d --build
docker compose run --rm api python -m app.cli create-admin --email you@example.com
```

The first start downloads several GB and takes a few minutes. Then open http://localhost:5173.
Next steps: the [demo walkthrough](../README.md#demo-walkthrough-about-15-minutes).

## Stopping and starting again

```powershell
docker compose down     # stop (your data is kept)
docker compose up -d    # start again
```

## Saving your changes to GitHub

```powershell
git add -A
git status              # check that no .env or other private file is listed
git commit -m "Describe what you changed"
git push
```

## Should SentinelQA be on the public internet?

No. It can run security attacks, so a public copy could be misused. The code is public on
GitHub, with screenshots and sample reports in the README; anyone who wants to try it runs it
on their own computer. To use it on your phone at home, see
[Opening the dashboard on your phone](DEVELOPMENT.md#opening-the-dashboard-on-your-phone-home-wi-fi-only).
