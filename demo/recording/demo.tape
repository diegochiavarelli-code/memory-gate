# The GIF at the top of the README: the demo in about a minute and a half, recorded with VHS
# (https://github.com/charmbracelet/vhs). From the repository root, with a fresh demo up (see docs/demo.md):
#   vhs demo/recording/demo.tape
Output docs/img/demo.gif

Set Shell "bash"
Set FontFamily "Menlo"
Set FontSize 15
Set Width 1440
Set Height 700
Set Padding 26
Set Theme "GitHub Dark"
Set TypingSpeed 28ms
Set WindowBar Colorful
Set CursorBlink false
Set WaitTimeout 90s
Set WaitPattern /\$\s*$/

Hide
Type "source demo/recording/rec.sh && clear" Enter
Sleep 1s
Show

Type "# One vault, two assistants: alice reads public + finance, bob reads public only." Enter
Sleep 1s
Type "python3 demo/try.py" Enter
Wait
Sleep 12s

Type "clear" Enter
Type "# Nothing was written: two proposals wait for a person." Enter
Type "review list" Enter
Wait
Sleep 5s
Type "review show 1" Enter
Wait
Sleep 7s

Type "clear" Enter
Type "# Approve alice's proposal, reject bob's, then run the one writer." Enter
Type "review approve 1 --revision 1" Enter
Wait
Sleep 3s
Type "review reject 2 --revision 1" Enter
Wait
Sleep 3s
Type "writer" Enter
Wait
Sleep 4s
Type "sync" Enter
Wait
Sleep 4s
Type "python3 demo/as_alice.py Projects/garden-planner.md" Enter
Wait
Sleep 7s

Type "clear" Enter
Type "# The verifier checks the wall from outside." Enter
Type "verify" Enter
Wait
Sleep 5s
Type "# Someone gives bob the finance scope by hand..." Enter
Type `sql "GRANT mg_scope_finance TO bob"` Enter
Wait
Sleep 2s
Type "verify" Enter
Wait
Sleep 10s
