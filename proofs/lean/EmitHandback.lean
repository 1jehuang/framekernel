import RkProofs.FormHandback
def main (args : List String) : IO Unit := do
  match FormLang.Experiments.LeaseHandback.native with
  | .ok b => IO.FS.writeBinFile args.head! b
  | .error e => throw (IO.userError e)
