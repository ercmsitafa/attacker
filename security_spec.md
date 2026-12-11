# Security Specification & Hardened Rules Audit

## 1. Data Invariants
1. A `UserProfile` at `/users/{userId}` can only be read, created, or updated by the verified authenticated user whose `request.auth.uid == userId`.
2. `LearningProgress` at `/users/{userId}/progress/state` belongs strictly to `userId` (`ownerId == request.auth.uid`), with bounded arrays (`completedLessons <= 200`, `completedLabs <= 50`) and bounded `examScores` map size (`<= 20`).
3. `StudyNote` at `/users/{userId}/notes/{noteId}` belongs strictly to `userId` (`ownerId == request.auth.uid`), with `content.size() <= 4000`, immutable `ownerId` and `createdAt`, and server-enforced `request.time` timestamps.

## 2. Adversarial Payloads Tested ("Dirty Dozen")
1. Unauthenticated read on `/users/uid1/progress/state` -> `PERMISSION_DENIED`
2. Cross-tenant read by `uid2` on `/users/uid1/notes/note1` -> `PERMISSION_DENIED`
3. Unverified email write (`email_verified: false`) -> `PERMISSION_DENIED`
4. Shadow field injection (`isAdmin: true`) on `/users/uid1` -> `PERMISSION_DENIED`
5. Spoofed `ownerId` (`ownerId: "victim"`) in `/users/uid1/notes/n1` -> `PERMISSION_DENIED`
6. Oversized document ID (`1500` chars) -> `PERMISSION_DENIED`
7. Oversized note content (`> 4000` chars) -> `PERMISSION_DENIED`
8. Unbounded array (`250` items in `completedLessons`) -> `PERMISSION_DENIED`
9. Client-forged `createdAt` / `updatedAt` timestamp -> `PERMISSION_DENIED`
10. Mutating immutable `ownerId` or `createdAt` on note update -> `PERMISSION_DENIED`
11. Cross-user list query on `/users/uid1/notes` by `uid2` -> `PERMISSION_DENIED`
12. Creating progress doc with arbitrary `progressId` other than `state` -> `PERMISSION_DENIED`
