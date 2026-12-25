display dialog "Remove TheLooper and its system service? This restores direct networking. Saved address history will remain in your user account." buttons {"Cancel", "Uninstall"} default button "Cancel" cancel button "Cancel" with title "TheLooper"
do shell script "'/Library/Application Support/TheLooper/uninstall'" with administrator privileges
