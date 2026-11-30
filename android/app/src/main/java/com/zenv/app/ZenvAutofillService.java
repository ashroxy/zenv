// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
package com.zenv.app;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.content.IntentSender;
import android.os.Build;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.view.autofill.AutofillId;
import android.widget.RemoteViews;
import androidx.annotation.NonNull;
import androidx.annotation.RequiresApi;
import java.util.ArrayList;
import java.util.List;

/**
 * AutofillService entry point. Never caches or silently returns plaintext secrets:
 * triggers explicit user authentication in MainActivity before deriving credentials.
 */
@RequiresApi(api = Build.VERSION_CODES.O)
public class ZenvAutofillService extends AutofillService {
    @Override
    public void onFillRequest(
            @NonNull FillRequest request,
            @NonNull CancellationSignal cancellationSignal,
            @NonNull FillCallback callback
    ) {
        List<FillContext> contexts = request.getFillContexts();
        if (contexts.isEmpty()) {
            callback.onSuccess(null);
            return;
        }

        AssistStructure structure = contexts.get(contexts.size() - 1).getStructure();
        List<AutofillId> targetIds = new ArrayList<>();
        collectAutofillIds(structure, targetIds);

        if (targetIds.isEmpty()) {
            callback.onSuccess(null);
            return;
        }

        Intent authIntent = new Intent(this, MainActivity.class);
        authIntent.putExtra("zenv_autofill_request", true);
        PendingIntent pending = PendingIntent.getActivity(
                this,
                0,
                authIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        IntentSender sender = pending.getIntentSender();

        RemoteViews presentation = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
        presentation.setTextViewText(android.R.id.text1, "Unlock ZenV Authority");

        AutofillId[] ids = targetIds.toArray(new AutofillId[0]);
        FillResponse response = new FillResponse.Builder()
                .setAuthentication(ids, sender, presentation)
                .build();
        callback.onSuccess(response);
    }

    @Override
    public void onSaveRequest(@NonNull SaveRequest request, @NonNull SaveCallback callback) {
        // ZenV derives credentials deterministically from policy capsules rather than saving raw secrets.
        callback.onSuccess();
    }

    private static void collectAutofillIds(AssistStructure structure, List<AutofillId> out) {
        int nodes = structure.getWindowNodeCount();
        for (int i = 0; i < nodes; i++) {
            traverseNode(structure.getWindowNodeAt(i).getRootViewNode(), out);
        }
    }

    private static void traverseNode(AssistStructure.ViewNode node, List<AutofillId> out) {
        String[] hints = node.getAutofillHints();
        if (hints != null && node.getAutofillId() != null) {
            for (String hint : hints) {
                if ("password".equalsIgnoreCase(hint) || "username".equalsIgnoreCase(hint)) {
                    out.add(node.getAutofillId());
                    break;
                }
            }
        }
        int childCount = node.getChildCount();
        for (int i = 0; i < childCount; i++) {
            traverseNode(node.getChildAt(i), out);
        }
    }
}
