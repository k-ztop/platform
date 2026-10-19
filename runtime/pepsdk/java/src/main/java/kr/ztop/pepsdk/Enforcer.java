// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Obligation enforcer for the Java PEP SDK.

package kr.ztop.pepsdk;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Obligation;

/**
 * Turns a decision into allow or deny at the PEP: a permit is used only when every obligation
 * it carries has a handler here and the handler succeeds. Types in ignore are skipped.
 */
public final class Enforcer {
    /** Carries out one obligation; an exception means it could not (the request is denied). */
    @FunctionalInterface
    public interface Handler {
        void handle(Obligation o) throws Exception;
    }

    /** The outcome: ok, or why a permit was not used (reason empty for a deny). */
    public record Result(boolean ok, String reason) {
    }

    private final Map<String, Handler> handlers;
    private final Set<String> ignore;

    public Enforcer(Map<String, Handler> handlers, Set<String> ignore) {
        this.handlers = Map.copyOf(handlers);
        this.ignore = Set.copyOf(ignore);
    }

    /** Obligation types this enforcer can carry out. */
    public List<String> handled() {
        List<String> out = new ArrayList<>(handlers.keySet());
        out.addAll(ignore);
        return out;
    }

    /** Carries out the obligations of a permit; a deny is just not ok. */
    public Result enforce(Decision d) {
        if (!d.decision()) {
            return new Result(false, "");
        }
        for (Obligation o : d.obligations()) {
            if (ignore.contains(o.type())) {
                continue;
            }
            Handler h = handlers.get(o.type());
            if (h == null) {
                return new Result(false, Model.DENY_OBLIGATION_UNSUPPORTED + ": obligation \"" + o.type() + "\" cannot be carried out here");
            }
            try {
                h.handle(o);
            } catch (Exception e) {
                return new Result(false, Model.DENY_OBLIGATION_UNSUPPORTED + ": obligation \"" + o.type() + "\": " + e.getMessage());
            }
        }
        return new Result(true, "");
    }

    /** The step_up obligation of a deny (acr_values, max_age), if any. */
    public static Optional<Obligation> stepUp(Decision d) {
        return d.obligations().stream().filter(o -> "step_up".equals(o.type())).findFirst();
    }
}
