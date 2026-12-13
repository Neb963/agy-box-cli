# Use Bash's normal job control and exit the managed shell on a service Stop.
trap 'exit 0' TERM
