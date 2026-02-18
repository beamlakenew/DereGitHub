/*
    SQL Server Login Permissions Audit Script
    ------------------------------------------
    Retrieves ALL server-level and database-level roles and permissions
    for the login [NW1\kjl7155] across every database, in ONE result set.

    Columns returned:
        LoginName, PermissionScope, DatabaseName, PrincipalName,
        RoleOrPermission, PermissionType, ObjectSchema, ObjectName,
        ObjectType, CanRead, CanWrite, CanExecute

    Usage:
        Run as sysadmin or a login with VIEW SERVER STATE + VIEW DEFINITION
        on all databases.
*/

SET NOCOUNT ON;

DECLARE @LoginName SYSNAME = N'NW1\kjl7155';

-- Temp table to hold all results
IF OBJECT_ID('tempdb..#LoginPermissions') IS NOT NULL
    DROP TABLE #LoginPermissions;

CREATE TABLE #LoginPermissions (
    LoginName           SYSNAME,
    PermissionScope     NVARCHAR(50),   -- 'Server' or 'Database'
    DatabaseName        SYSNAME NULL,
    PrincipalName       SYSNAME,
    RoleOrPermission    NVARCHAR(256),
    PermissionType      NVARCHAR(60),   -- 'Role Membership' or the state_desc
    ObjectSchema        SYSNAME NULL,
    ObjectName          SYSNAME NULL,
    ObjectType          NVARCHAR(60) NULL,
    CanRead             NVARCHAR(3),    -- YES / NO
    CanWrite            NVARCHAR(3),
    CanExecute          NVARCHAR(3)
);

-----------------------------------------------------------------------
-- 1. Server-level role memberships
-----------------------------------------------------------------------
INSERT INTO #LoginPermissions
SELECT
    @LoginName,
    'Server',
    NULL,
    sp.name,
    sr.name                     AS RoleOrPermission,
    'Role Membership'           AS PermissionType,
    NULL, NULL, NULL,
    CASE WHEN sr.name IN ('sysadmin','bulkadmin','db_datareader','setupadmin')
         THEN 'YES' ELSE 'NO' END,
    CASE WHEN sr.name IN ('sysadmin','bulkadmin','setupadmin')
         THEN 'YES' ELSE 'NO' END,
    CASE WHEN sr.name IN ('sysadmin')
         THEN 'YES' ELSE 'NO' END
FROM sys.server_principals sp
JOIN sys.server_role_members srm ON sp.principal_id = srm.member_principal_id
JOIN sys.server_principals sr   ON srm.role_principal_id = sr.principal_id
WHERE sp.name = @LoginName;

-----------------------------------------------------------------------
-- 2. Server-level explicit permissions
-----------------------------------------------------------------------
INSERT INTO #LoginPermissions
SELECT
    @LoginName,
    'Server',
    NULL,
    sp.name,
    spe.permission_name         AS RoleOrPermission,
    spe.state_desc              AS PermissionType,
    NULL, NULL,
    spe.class_desc,
    CASE WHEN spe.permission_name IN (
            'SELECT','VIEW ANY DATABASE','VIEW SERVER STATE',
            'VIEW ANY DEFINITION','VIEW DEFINITION',
            'CONNECT SQL','CONNECT ANY DATABASE')
         THEN 'YES' ELSE 'NO' END,
    CASE WHEN spe.permission_name IN (
            'INSERT','UPDATE','DELETE','ALTER ANY DATABASE',
            'CREATE ANY DATABASE','ALTER','CONTROL SERVER')
         THEN 'YES' ELSE 'NO' END,
    CASE WHEN spe.permission_name IN (
            'EXECUTE','CONTROL SERVER')
         THEN 'YES' ELSE 'NO' END
FROM sys.server_principals sp
JOIN sys.server_permissions spe ON sp.principal_id = spe.grantee_principal_id
WHERE sp.name = @LoginName;

-----------------------------------------------------------------------
-- 3. Iterate every database for DB-level roles & permissions
-----------------------------------------------------------------------
DECLARE @sql NVARCHAR(MAX);

SET @sql = N'';

-- Build dynamic SQL per database
SELECT @sql = @sql + N'
BEGIN TRY
    USE ' + QUOTENAME(d.name) + N';

    -- 3a. Database role memberships (direct)
    INSERT INTO #LoginPermissions
    SELECT
        ''' + REPLACE(@LoginName, '''', '''''') + N''',
        ''Database'',
        ''' + REPLACE(d.name, '''', '''''') + N''',
        dp.name,
        dr.name,
        ''Role Membership'',
        NULL, NULL, NULL,
        CASE WHEN dr.name IN (''db_datareader'',''db_owner'',''sysadmin'')
             THEN ''YES'' ELSE ''NO'' END,
        CASE WHEN dr.name IN (''db_datawriter'',''db_owner'',''db_ddladmin'',''sysadmin'')
             THEN ''YES'' ELSE ''NO'' END,
        CASE WHEN dr.name IN (''db_owner'',''sysadmin'')
             THEN ''YES'' ELSE ''NO'' END
    FROM sys.database_principals dp
    JOIN sys.database_role_members drm ON dp.principal_id = drm.member_principal_id
    JOIN sys.database_principals dr   ON drm.role_principal_id = dr.principal_id
    WHERE dp.name = ''' + REPLACE(@LoginName, '''', '''''') + N'''
       OR dp.sid = SUSER_SID(''' + REPLACE(@LoginName, '''', '''''') + N''');

    -- 3b. Explicit database-level permissions
    INSERT INTO #LoginPermissions
    SELECT
        ''' + REPLACE(@LoginName, '''', '''''') + N''',
        ''Database'',
        ''' + REPLACE(d.name, '''', '''''') + N''',
        dp.name,
        dpe.permission_name,
        dpe.state_desc,
        SCHEMA_NAME(o.schema_id),
        o.name,
        o.type_desc,
        CASE WHEN dpe.permission_name IN (''SELECT'',''REFERENCES'',''VIEW DEFINITION'',''SHOWPLAN'',''CONNECT'')
             THEN ''YES'' ELSE ''NO'' END,
        CASE WHEN dpe.permission_name IN (''INSERT'',''UPDATE'',''DELETE'',''ALTER'',''CONTROL'')
             THEN ''YES'' ELSE ''NO'' END,
        CASE WHEN dpe.permission_name IN (''EXECUTE'',''CONTROL'')
             THEN ''YES'' ELSE ''NO'' END
    FROM sys.database_principals dp
    JOIN sys.database_permissions dpe ON dp.principal_id = dpe.grantee_principal_id
    LEFT JOIN sys.objects o           ON dpe.major_id   = o.object_id
                                     AND dpe.class      = 1       -- OBJECT_OR_COLUMN
    WHERE dp.name = ''' + REPLACE(@LoginName, '''', '''''') + N'''
       OR dp.sid = SUSER_SID(''' + REPLACE(@LoginName, '''', '''''') + N''');

    -- 3c. Permissions inherited through database role memberships
    INSERT INTO #LoginPermissions
    SELECT
        ''' + REPLACE(@LoginName, '''', '''''') + N''',
        ''Database'',
        ''' + REPLACE(d.name, '''', '''''') + N''',
        dp.name + '' (via '' + dr.name + '')'',
        rpe.permission_name,
        rpe.state_desc,
        SCHEMA_NAME(o.schema_id),
        o.name,
        o.type_desc,
        CASE WHEN rpe.permission_name IN (''SELECT'',''REFERENCES'',''VIEW DEFINITION'',''SHOWPLAN'',''CONNECT'')
             THEN ''YES'' ELSE ''NO'' END,
        CASE WHEN rpe.permission_name IN (''INSERT'',''UPDATE'',''DELETE'',''ALTER'',''CONTROL'')
             THEN ''YES'' ELSE ''NO'' END,
        CASE WHEN rpe.permission_name IN (''EXECUTE'',''CONTROL'')
             THEN ''YES'' ELSE ''NO'' END
    FROM sys.database_principals dp
    JOIN sys.database_role_members drm ON dp.principal_id   = drm.member_principal_id
    JOIN sys.database_principals dr    ON drm.role_principal_id = dr.principal_id
    JOIN sys.database_permissions rpe  ON dr.principal_id   = rpe.grantee_principal_id
    LEFT JOIN sys.objects o            ON rpe.major_id      = o.object_id
                                      AND rpe.class         = 1
    WHERE (dp.name = ''' + REPLACE(@LoginName, '''', '''''') + N'''
       OR dp.sid = SUSER_SID(''' + REPLACE(@LoginName, '''', '''''') + N'''))
      AND rpe.permission_name <> ''CONNECT'';

END TRY
BEGIN CATCH
    -- Skip databases we cannot access
    PRINT ''Skipped database: ' + REPLACE(d.name, '''', '''''') + N' - '' + ERROR_MESSAGE();
END CATCH
'
FROM sys.databases d
WHERE d.state_desc = 'ONLINE'
  AND d.is_read_only = 0
  AND d.database_id > 0;

EXEC sp_executesql @sql;

-----------------------------------------------------------------------
-- 4. Return the single consolidated result set
-----------------------------------------------------------------------
SELECT
    LoginName,
    PermissionScope,
    ISNULL(DatabaseName, '-')       AS DatabaseName,
    PrincipalName,
    RoleOrPermission,
    PermissionType,
    ISNULL(ObjectSchema, '-')       AS ObjectSchema,
    ISNULL(ObjectName, '-')         AS ObjectName,
    ISNULL(ObjectType, '-')         AS ObjectType,
    CanRead,
    CanWrite,
    CanExecute
FROM #LoginPermissions
ORDER BY
    PermissionScope DESC,       -- Server first, then Database
    DatabaseName,
    PermissionType,
    RoleOrPermission;

DROP TABLE #LoginPermissions;
