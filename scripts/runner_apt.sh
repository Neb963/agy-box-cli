# CI prerequisites come from the hosted runner's official Ubuntu sources.
# Keep the runner's optional vendor feeds outside this transaction.
runner_ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -r $runner_ubuntu_sources ]]; then
  runner_ubuntu_sources=/etc/apt/sources.list
fi
test -r "$runner_ubuntu_sources"
runner_apt=(sudo apt-get
  -o "Dir::Etc::sourcelist=$runner_ubuntu_sources" -o Dir::Etc::sourceparts=-
  -o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20)
