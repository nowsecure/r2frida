import { javaPerform } from "./index.js";
import Java from "frida-java-bridge";

export function uiAlert(args: string[]) {
    if (args.length < 2) {
        return "Usage: ?E title message";
    }
    const title = args[0];
    const message = args.slice(1).join(" ");
    Java.perform(function () {
        const System = Java.use("java.lang.System");
        const ActivityThread = Java.use("android.app.ActivityThread");
        const AlertDialogBuilder = Java.use("android.app.AlertDialog$Builder");
        const DialogInterfaceOnClickListener = Java.use(
            "android.content.DialogInterface$OnClickListener",
        );
        const onCreate = Java.use("android.app.Activity").onCreate.overload(
            "android.os.Bundle",
        );
        onCreate.implementation = function (savedInstanceState: any) {
            // Get Main Activity
            const application = ActivityThread.currentApplication();
            const launcherIntent = application.getPackageManager()
                .getLaunchIntentForPackage(application.getPackageName());
            const launchActivityInfo = launcherIntent.resolveActivityInfo(
                application.getPackageManager(),
                0,
            );
            // Alert Will Only Execute On Main Package Activity Creation
            if (
                launchActivityInfo.name.value ===
                    this.getComponentName().getClassName()
            ) {
                const alert = AlertDialogBuilder.$new(this);
                alert.setTitle(title);
                alert.setMessage(message); // "What you want to do now?");
                /*
                alert.setPositiveButton("Dismiss", Java.registerClass({
                  name: 'il.co.realgame.OnClickListenerPositive',
                  implements: [DialogInterfaceOnClickListener],
                  methods: {
                    getName: () => {
                      return 'OnClickListenerPositive';
                    },
                    onClick: (dialog, which) => {
                      // Dismiss
                      dialog.dismiss();
                    }
                  }
                }).$new());
                alert.setNegativeButton("Force Close!", Java.registerClass({
                  name: 'il.co.realgame.OnClickListenerNegative',
                  implements: [DialogInterfaceOnClickListener],
                  methods: {
                    getName: () => {
                      return 'OnClickListenerNegative';
                    },
                    onClick: (dialog, which) => {
                      // Close Application
                      currentActivity.finish();
                      System.exit(0);
                    }
                  }
                }).$new());
                */
                // Create Alert
                alert.create().show();
                onCreate.implementation = null;
            }
            return this.onCreate.overload("android.os.Bundle").call(
                this,
                savedInstanceState,
            );
        };
    });
    return "alert will show on the next activity creation";
}

export function getPackageName(): string {
    let result = "";
    javaPerform(function () {
        const ActivityThread = Java.use("android.app.ActivityThread");
        const application = ActivityThread.currentApplication();
        result = application.getPackageName();
    });
    return result;
}
