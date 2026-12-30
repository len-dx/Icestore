"""App IDs and profiles for an app and its extensions."""

from dataclasses import dataclass, field
from datetime import datetime, timezone

from icestore.core import log
from icestore.core.tasks import UserError
from icestore.core.types import BundleNeed

from .errors import PortalError
from .portal import APP_GROUPS, AppId, Portal, Team

FREE_LIMIT = 10
LIMIT_REACHED = 9120
NOT_AVAILABLE = 9401


@dataclass
class Provision:
    """What one bundle is signed with."""

    identifier: str
    app_id: AppId
    profile: bytes = field(repr=False)
    groups: list[str] = field(default_factory=list)


def target_id(original: str, team: str) -> str:
    return original if original.endswith("." + team) else "%s.%s" % (original, team)


def targets(bundles: list[BundleNeed], team: str, main: str | None = None) -> dict[str, str]:
    """New identifiers. The first bundle is the app; iOS wants the others' to begin with the app's."""
    first = bundles[0].original
    main = main or target_id(first, team)
    result = {first: main}
    for b in bundles[1:]:
        tail = b.original[len(first):] if b.original.startswith(first + ".") else "." + b.original.rpartition(".")[2]
        result[b.original] = main + tail
    return result


def ensure(portal: Portal, team: Team, bundles: list[BundleNeed], single: bool,
           main: str | None = None) -> dict[str, Provision]:
    """`single`: the extensions use the app's App ID, which saves App IDs on a free Apple ID."""
    names = targets(bundles, team.id, main)
    memory_requested = any(n.increased_memory or n.extended_virtual_addressing for n in bundles)
    if memory_requested:
        single = False
    needs = [_merged(bundles)] if single else bundles
    there = {a.identifier: a for a in portal.app_ids(team.id)}
    missing = [n for n in needs if names[n.original] not in there]
    if team.free and len(there) + len(missing) > FREE_LIMIT:
        raise _no_room(list(there.values()), len(missing), can_share=not memory_requested)
    group_ids: dict[str, str] | None = None
    result = {}
    for need in needs:
        app = there.get(names[need.original]) or _add(
            portal, team, names[need.original], need.name, can_share=not memory_requested)
        groups = [target_id(g, team.id) for g in dict.fromkeys(need.groups)]
        if groups:
            group_ids = portal.groups(team.id) if group_ids is None else group_ids
            groups = _give_groups(portal, team.id, app, groups, group_ids)
        if need.increased_memory or need.extended_virtual_addressing:
            try:
                portal.add_memory_capabilities(team.id, app, increased=need.increased_memory,
                                               extended=need.extended_virtual_addressing)
            except PortalError as e:
                log.line("app id: requested memory capabilities unavailable: %s" % e)
        result[need.original] = Provision(names[need.original], app, portal.profile(team.id, app), groups)
    if single:
        only = result[bundles[0].original]
        for b in bundles[1:]:
            result[b.original] = Provision(names[b.original], only.app_id, only.profile, only.groups)
    return result


def _merged(bundles: list[BundleNeed]) -> BundleNeed:
    return BundleNeed(bundles[0].original, bundles[0].name, [g for b in bundles for g in b.groups],
                      any(b.increased_memory for b in bundles),
                      any(b.extended_virtual_addressing for b in bundles),
                      any(b.original_increased_memory for b in bundles),
                      any(b.original_extended_virtual_addressing for b in bundles))


def _add(portal: Portal, team: Team, identifier: str, name: str, can_share: bool = True) -> AppId:
    try:
        return portal.add_app_id(team.id, identifier, name)
    except PortalError as e:
        if e.code == LIMIT_REACHED:
            raise _no_room(portal.app_ids(team.id), 1, can_share=can_share) from e
        if e.code == NOT_AVAILABLE:
            raise UserError("Another Apple ID already uses the App ID %s. Choose another one under More options."
                            % identifier) from e
        raise


def _give_groups(portal: Portal, team_id: str, app: AppId, groups: list[str], known: dict[str, str]) -> list[str]:
    """The groups Apple gave. An app without its groups still runs, so a refusal does not stop it."""
    try:
        for g in groups:
            if g not in known:
                known[g] = portal.add_group(team_id, g, "Icestore " + g)
        if app.features.get(APP_GROUPS) is not True:
            app = portal.set_features(team_id, app, {APP_GROUPS: True})
        portal.assign_groups(team_id, app, [known[g] for g in groups])
        return groups
    except PortalError as e:
        log.line("app groups: %s" % e)
        return []


def _no_room(there: list[AppId], wanted: int, can_share: bool = True) -> UserError:
    dates = sorted(a.expires for a in there if a.expires)
    text = "A free Apple ID can have %d App IDs in 7 days. %d are in use and this app needs %d more." % (
        FREE_LIMIT, len(there), wanted)
    if dates:
        text += " The next one becomes free on %s." % _local(dates[0])
    if wanted > 1 and can_share:
        text += " Using one App ID for the app and its extensions, or leaving the extensions out, needs fewer."
    return UserError(text)


def _local(date: datetime) -> str:
    return date.replace(tzinfo=date.tzinfo or timezone.utc).astimezone().strftime("%A, %d %B at %H:%M")
