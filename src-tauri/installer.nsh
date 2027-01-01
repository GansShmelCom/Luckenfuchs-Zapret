; Оформление установщика: цвета и картинки те же, что в программе.
!define INK "0B1C24"
!define MUTED "33474F"
SetFont "Segoe UI" 9
!define SNOW "EEF2F2"
!define MUI_BGCOLOR "${SNOW}"
!define MUI_TEXTCOLOR "${INK}"
!define MUI_INSTFILESPAGE_COLORS "${INK} FFFFFF"
!define MUI_INSTFILESPAGE_PROGRESSBAR "colored"
!define MUI_UNICON "${TAURIDIR}\icons\uninstall.ico"
!define MUI_HEADERIMAGE_RIGHT
!define MUI_CUSTOMFUNCTION_GUIINIT StyleWindow
!define MUI_CUSTOMFUNCTION_UNGUIINIT un.StyleWindow

!define MUI_WELCOMEPAGE_TITLE "Lückenfuchs найдёт лазейку"
!define MUI_WELCOMEPAGE_TEXT "Программа открывает YouTube, Discord, Telegram и другие заблокированные сайты. Банки, Госуслуги и игры работают как обычно.$\r$\n$\r$\nЕсли у вас стоит ShmelPK Zapret, закройте его через значок у часов. Установщик удалит старую версию, а настройки сохранит.$\r$\n$\r$\nУстановка займёт меньше минуты."
!define MUI_DIRECTORYPAGE_TEXT_TOP "Если не знаете, что выбрать, оставьте папку как есть."
!define MUI_FINISHPAGE_TITLE "Готово"
!define MUI_FINISHPAGE_TEXT "Выключите VPN, откройте программу и нажмите «Начать»: она сама подберёт обход. Windows спросит разрешение, это нормально."
!define MUI_FINISHPAGE_RUN_TEXT "Открыть Lückenfuchs"
!define MUI_FINISHPAGE_LINK "Вопросы и идеи: @panopticon88 в Telegram"
!define MUI_FINISHPAGE_LINK_LOCATION "tg://resolve?domain=panopticon88"
!define MUI_FINISHPAGE_LINK_COLOR "96520F"

!macro STYLE_FUNCTIONS un
Function ${un}StyleWindow
  Call ${un}PickImages
  SetCtlColors $HWNDPARENT "${INK}" "${SNOW}"
  GetDlgItem $0 $HWNDPARENT 1028
  SetCtlColors $0 "${MUTED}" "${SNOW}"
  EnableWindow $0 1   ; выключенная надпись рисуется бледной
  GetDlgItem $0 $HWNDPARENT 1256
  SetCtlColors $0 "${MUTED}" "${SNOW}"
FunctionEnd

; Фон внутренней страницы и всех подписей на ней
Function ${un}StyleInner
  FindWindow $0 "#32770" "" $HWNDPARENT
  SetCtlColors $0 "${INK}" "${SNOW}"
  StrCpy $1 0
  ${Do}
    FindWindow $1 "" "" $0 $1
    ${If} $1 = 0
      ${ExitDo}
    ${EndIf}
    System::Call 'user32::GetClassNameW(p r1, w .r2, i 64)'
    ${If} $2 == "Static"
    ${OrIf} $2 == "Button"
      SetCtlColors $1 "${INK}" "${SNOW}"
    ${EndIf}
  ${Loop}
FunctionEnd

Function ${un}StyleProgress
  Call ${un}StyleInner
  FindWindow $0 "#32770" "" $HWNDPARENT
  GetDlgItem $1 $0 1004
  System::Call 'uxtheme::SetWindowTheme(p r1, w "", w "")'
  SendMessage $1 0x409 0 0x3A82E5   ; цвет полосы (BGR): лис
  SendMessage $1 0x2001 0 0xDFD5D5  ; фон полосы
FunctionEnd
!macroend

; Картинки ровно под масштаб экрана: растянутые Windows показывает с зазубринами.
!macro PICK_IMAGES un
Function ${un}PickImages
  System::Call 'user32::GetDpiForWindow(p $HWNDPARENT) i .r0'
  ${If} $0 > 168
    File "/oname=$PLUGINSDIR\modern-wizard.bmp" "${TAURIDIR}\icons\installer-side-200.bmp"
    File "/oname=$PLUGINSDIR\modern-header.bmp" "${TAURIDIR}\icons\installer-header-200.bmp"
  ${ElseIf} $0 > 132
    File "/oname=$PLUGINSDIR\modern-wizard.bmp" "${TAURIDIR}\icons\installer-side-150.bmp"
    File "/oname=$PLUGINSDIR\modern-header.bmp" "${TAURIDIR}\icons\installer-header-150.bmp"
  ${ElseIf} $0 > 108
    File "/oname=$PLUGINSDIR\modern-wizard.bmp" "${TAURIDIR}\icons\installer-side-125.bmp"
    File "/oname=$PLUGINSDIR\modern-header.bmp" "${TAURIDIR}\icons\installer-header-125.bmp"
  ${EndIf}
  ${If} $0 > 108
    SetBrandingImage /IMGID=1046 /RESIZETOFIT "$PLUGINSDIR\modern-header.bmp"
  ${EndIf}
FunctionEnd
!macroend
!insertmacro PICK_IMAGES ""
!insertmacro PICK_IMAGES "un."
!insertmacro STYLE_FUNCTIONS ""
!insertmacro STYLE_FUNCTIONS "un."

Function StyleDirectory
  Call StyleInner
  GetDlgItem $1 $0 1019
  SetCtlColors $1 "${INK}" "FFFFFF"
  GetDlgItem $1 $0 1020
  System::Call 'uxtheme::SetWindowTheme(p r1, w "", w "")'
FunctionEnd

Function un.StyleConfirm
  Call un.ConfirmShow
  Call un.StyleInner
FunctionEnd

; Программа раньше называлась ShmelPK Zapret: убираем старую установку, чтобы не осталось
; двух программ и двух ярлыков. Настройки лежат в ProgramData и сохраняются.
!macro NSIS_HOOK_PREINSTALL
  ReadRegStr $R0 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\ShmelPK Zapret" "UninstallString"
  ${If} $R0 != ""
    DetailPrint "Удаляю прежнюю версию (ShmelPK Zapret)"
    ExecWait '$R0 /S'
    Sleep 2000
    ; Движок прежней версии мог остаться без хозяина
    nsExec::Exec 'taskkill /F /IM winws2.exe'
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Windows запоминает значки: просим показать новый сразу.
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
!macroend
