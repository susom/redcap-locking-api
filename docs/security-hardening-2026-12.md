# Security changes, December 2026

## Form rights

REDCap stores 128 for "no access", 129 for read only and 130 or higher for view & edit since the per-form delete right exists. 0 to 3 are the
old values, and both kinds are in use. The check uses `UserRights::hasDataViewingRights()`. A plain "greater than 0" would let users with
no access in.

Test (local REDCap 17.6.7): 0, 1, 2, 3, 128, 129, 130, 138 and no value.
