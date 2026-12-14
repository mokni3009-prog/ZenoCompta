!macro NSIS_HOOK_POSTINSTALL
  CreateShortCut "$DESKTOP\Zeno Compta.lnk" "$INSTDIR\Zeno Compta.exe"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  Delete "$DESKTOP\Zeno Compta.lnk"
!macroend
