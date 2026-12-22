<?php
/**
 * REDCap External Module: Locking API
 * Lock, unlock and read the lock status of instruments using API calls
 * @author Luke Stevens, Murdoch Children's Research Institute
 */
namespace MCRI\LockingAPI;

use DateTime;
use ExternalModules\ExternalModules;
use ExternalModules\AbstractExternalModule;
use Logging;
use Project;
use REDCap;
use RestUtility;

/**
 * REDCap External Module: Locking API
 */
class LockingAPI extends AbstractExternalModule
{
        protected static $AllowedFormats = array('json', 'csv', 'xml');

        protected static function errorResponse($message) {
                self::sendResponse(400, $message);
        }

        protected static function sendResponse($status=200, $response='') {
                RestUtility::sendResponse($status, $response);
        }

        private $lang;
        private $page;
        private $project_id;
        private $super_user;
        private $user;
        private $user_rights;
        private $get;
        private $post;
        private $request;
        private $returnFormat;
        private $record;
        private $event_id;
        private $instrument;
        private $instance;
        private $lock_status;

        public function __construct() {
                parent::__construct();
                global $lang, $user_rights;
                $this->page = PAGE;
                $this->lang = &$lang;
                $this->user_rights = &$user_rights;
                $this->get = &$_GET;
                $this->post = &$_POST;
        }

        protected function isModuleEnabledForProject() {
                return ExternalModules::getProjectSetting($this->PREFIX, $this->project_id, ExternalModules::KEY_ENABLED);
        }

        /**
         * Strictly parse a positive base-10 integer (rejects trailing chars, whitespace, signs, leading zeros, floats).
         * @param mixed $value
         * @return int|false
         */
        protected function parsePositiveInt($value) {
                if (is_int($value)) {
                        return $value >= 1 ? $value : false;
                }
                if (is_string($value) && ctype_digit($value)) {
                        return filter_var($value, FILTER_VALIDATE_INT, array('options' => array('min_range' => 1)));
                }
                return false;
        }

        protected function hasFormAccess($formName) {
                if ($this->super_user) {
                        return true;
                }
                if (!isset($this->user_rights['forms']) || !is_array($this->user_rights['forms'])) {
                        return false;
                }
                return self::canViewForm($this->user_rights, $formName);
        }

        /** Any access to a form. REDCap stores 128 for "no access" and higher values for access since the per-form delete right exists; 0 to 3 are the old values. */
        private static function canViewForm(array $rights, $form)
        {
                $right = $rights['forms'][$form] ?? '';
                return method_exists('\UserRights', 'hasDataViewingRights')
                    ? !\UserRights::hasDataViewingRights($right, 'no-access')
                    : in_array((string) $right, ['1', '2', '3'], true);
        }

        protected function escapeXml($value) {
                return htmlspecialchars((string)$value, ENT_XML1 | ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        }

        protected function escapeCsvField($value) {
                $str = (string)$value;
                if ($str !== '' && preg_match('/^[=+\-@\t\r]/', $str)) {
                        $str = "'" . $str;
                }
                if (preg_match('/[,"\r\n]/', $str)) {
                        $str = '"' . str_replace('"', '""', $str) . '"';
                }
                return $str;
        }

        protected function processLockingApiRequest($requireLockRight = false) {
                global $Proj, $longitudinal;

                $this->request = RestUtility::processRequest(true);
                $requestVars = $this->request->getRequestVars();

                $this->user = isset($requestVars['username']) && is_string($requestVars['username']) ? $requestVars['username'] : '';
                $this->super_user = defined('SUPER_USER') && (string)SUPER_USER === '1';
                $validatedPid = $this->parsePositiveInt($requestVars['projectid'] ?? null);
                if ($this->user === '' || $validatedPid === false) {
                        self::sendResponse(403, "Invalid API authentication context.");
                }
                $this->project_id = $validatedPid;
                $Proj = $this->Proj = new Project($this->project_id);
                $longitudinal = $this->Proj->longitudinal;

                if (!$this->isModuleEnabledForProject()) {
                        self::errorResponse("The requested module is currently disabled on this project.");
                }

                $rights = REDCap::getUserRights($this->user);
                if (!$this->super_user && (!is_array($rights) || !isset($rights[$this->user]) || !is_array($rights[$this->user]))) {
                        self::sendResponse(403, "You do not have access to this project.");
                }
                $this->user_rights = (is_array($rights) && isset($rights[$this->user]) && is_array($rights[$this->user]))
                        ? $rights[$this->user]
                        : array();

                if ($requireLockRight && !$this->super_user && (int)($this->user_rights['lock_record'] ?? 0) <= 0) {
                        self::sendResponse(403, "You do not have Lock/Unlock Records permission");
                }

                $this->validatePostParams();
        }

        protected function validatePostParams() {
                if (!isset($this->Proj)) { throw new \Exception("Can't validate POST params without first setting Proj."); }
                $this->returnFormat = $this->validateReturnFormat();
                $this->record = $this->validateRecord();
                $this->event_id = $this->validateEvent();
                $this->instrument = $this->validateInstrument();
                $this->instance = $this->validateInstance();
        }

        protected function validateReturnFormat() {
                $requestVars = $this->request->getRequestVars();
                if (isset($this->post['returnFormat']) && $this->post['returnFormat'] !== '') {
                        $fmt = $requestVars['returnFormat'] ?? null;
                        if (!is_string($fmt) || !in_array($fmt, static::$AllowedFormats, true)) {
                                self::errorResponse("Unrecognised return format specified.");
                        }
                        return $fmt;
                }
                return 'xml';
        }

        protected function validateRecord() {
                if (!isset($this->post['record']) || !is_string($this->post['record']) || $this->post['record'] === '') {
                        self::errorResponse("Record not supplied.");
                }
                $recordId = urldecode($this->post['record']);
                $this->post['record'] = $recordId;

                $params = array(
                        'project_id' => $this->project_id,
                        'records' => array($recordId),
                );
                if (!$this->super_user && !empty($this->user_rights['group_id'])) {
                        $params['groups'] = array((int)$this->user_rights['group_id']);
                }
                $rec = REDCap::getData($params);

                if (!is_array($rec) || !isset($rec[$recordId])) {
                        self::errorResponse("Record not found or not accessible.");
                }
                return $recordId;
        }

        protected function validateEvent() {
                $eventId = '';
                if (!$this->Proj->longitudinal || !isset($this->post['event']) || $this->post['event'] === '') {
                        return $eventId;
                }
                $rawEvent = $this->post['event'];
                $eventInt = $this->parsePositiveInt($rawEvent);
                if ($eventInt !== false) {
                        if (false === REDCap::getEventNames(false, false, $eventInt)) {
                                self::errorResponse("Invalid event id.");
                        }
                        return (string)$eventInt;
                }
                if (is_string($rawEvent)) {
                        $resolved = REDCap::getEventIdFromUniqueEvent($rawEvent);
                        if ($resolved === false) {
                                self::errorResponse("Invalid event name.");
                        }
                        return (string)(int)$resolved;
                }
                self::errorResponse("Invalid event parameter.");
                return '';
        }

        protected function validateInstrument() {
                $formname = '';
                if (!isset($this->post['instrument']) || $this->post['instrument'] === '') {
                        return $formname;
                }
                if (!is_string($this->post['instrument'])) {
                        self::errorResponse("Invalid instrument parameter.");
                }
                $formname = $this->post['instrument'];
                if (false === REDCap::getInstrumentNames($formname)) {
                        self::errorResponse("Invalid instrument.");
                }
                if (!$this->hasFormAccess($formname)) {
                        self::sendResponse(403, "You do not have access to the requested instrument.");
                }

                // if event supplied, check that event/instrument combo is valid
                if ($this->event_id !== '' && !in_array($formname . '_complete', REDCap::getValidFieldsByEvents($this->project_id, (int)$this->event_id, false), true)) {
                        self::errorResponse("Invalid event/instrument combination.");
                }
                return $formname;
        }

        protected function validateInstance() {
                if (!isset($this->post['instance']) || $this->post['instance'] === '') {
                        return '';
                }
                $instanceInt = $this->parsePositiveInt($this->post['instance']);
                if ($instanceInt === false) {
                        self::errorResponse("Invalid instance value.");
                }

                if ($instanceInt > 1) {
                        $eventArg = $this->event_id !== '' ? (int)$this->event_id : null;
                        if ($this->instrument === '') {
                                if ($eventArg === null || !$this->Proj->isRepeatingFormOrEvent($eventArg, null)) {
                                        self::errorResponse("Not a repeating event.");
                                }
                        } else {
                                if ($eventArg !== null && !$this->Proj->isRepeatingFormOrEvent($eventArg, $this->instrument)) {
                                        self::errorResponse("Invalid repeating event/instrument combination.");
                                }
                        }
                }
                return (string)$instanceInt;
        }

        public function readCurrentLockStatus() {
                if ($this->Proj->longitudinal) {
                        $events = REDCap::getEventNames(true, false);
                } else {
                        $events = array($this->Proj->firstEventId => '');
                }
                $forms = REDCap::getInstrumentNames();

                // make array of event-form mapping filtered strictly by per-form access rights
                $eventForms = array();
                $includedForms = array();
                $includedFormStatusFields = array();
                foreach ($events as $eventId => $event_name) {
                        if ($this->event_id === '' || (int)$this->event_id === (int)$eventId) {
                                if ($this->Proj->longitudinal) {
                                        $eventFields = REDCap::getValidFieldsByEvents($this->project_id, $event_name, false);
                                } else {
                                        $eventFields = REDCap::getFieldNames();
                                }
                                foreach (array_keys($forms) as $form_name) {
                                        if (!$this->hasFormAccess($form_name)) {
                                                continue;
                                        }
                                        if (($this->instrument === '' || $this->instrument === $form_name) && in_array($form_name . '_complete', $eventFields, true)) {
                                                $includedForms[] = $form_name;
                                                $includedFormStatusFields[] = $form_name . '_complete';
                                                $eventForms[(int)$eventId]['event_name'] = $event_name;
                                                $eventForms[(int)$eventId]['event_forms'][$form_name]['is_repeating'] = $this->Proj->isRepeatingFormOrEvent($eventId, $form_name);
                                                $eventForms[(int)$eventId]['event_forms'][$form_name]['data'] = array();
                                        }
                                }
                        }
                }

                $includedForms = array_values(array_unique($includedForms));
                $includedFormStatusFields = array_values(array_unique($includedFormStatusFields));
                $eventIds = array_values(array_map('intval', array_keys($eventForms)));

                if (empty($eventIds) || empty($includedForms) || empty($includedFormStatusFields)) {
                        $this->lock_status = $eventForms;
                        return;
                }

                $data_table = method_exists('\REDCap', 'getDataTable') ? \REDCap::getDataTable($this->project_id) : "redcap_data";
                if (!preg_match('/^redcap_data\d*$/', $data_table)) {
                        throw new \Exception("Invalid data table name.");
                }

                $eventPlaceholders = implode(',', array_fill(0, count($eventIds), '?'));
                $fieldPlaceholders = implode(',', array_fill(0, count($includedFormStatusFields), '?'));
                $formPlaceholders = implode(',', array_fill(0, count($includedForms), '?'));

                // read recorded form status values using parameterized SQL
                $sql = "SELECT record, event_id, field_name, value, instance FROM $data_table "
                     . "WHERE project_id = ? AND record = ? "
                     . "AND event_id IN ($eventPlaceholders) "
                     . "AND field_name IN ($fieldPlaceholders)";
                $params = array_merge(array((int)$this->project_id, (string)$this->record), $eventIds, $includedFormStatusFields);

                $r = $this->query($sql, $params);
                if ($r && $r->num_rows > 0) {
                        while ($row = $r->fetch_assoc()) {
                                $e = (int)$row['event_id'];
                                $f = substr($row['field_name'], 0, strlen($row['field_name']) - 9);
                                $i = is_null($row['instance']) ? '1' : (string)$row['instance'];
                                $v = $row['value'];
                                if ($this->instance === '' || $this->instance === $i) {
                                        $eventForms[$e]['event_forms'][$f]['data'][$i]['form_status'] = $v;
                                }
                        }
                }

                // read current lock status (form cannot be locked and have no data - always at least form status = '0')
                $sql = "SELECT record, event_id, form_name, instance, username, timestamp FROM redcap_locking_data "
                     . "WHERE project_id = ? AND record = ? "
                     . "AND event_id IN ($eventPlaceholders) "
                     . "AND form_name IN ($formPlaceholders) "
                     . "ORDER BY record, event_id, form_name, instance";
                $params = array_merge(array((int)$this->project_id, (string)$this->record), $eventIds, $includedForms);

                $r = $this->query($sql, $params);
                if ($r && $r->num_rows > 0) {
                        while ($row = $r->fetch_assoc()) {
                                $e = (int)$row['event_id'];
                                $f = $row['form_name'];
                                $i = (string)$row['instance'];
                                $u = $row['username'];
                                $t = $row['timestamp'];
                                if ($this->instance === '' || $this->instance === $i) {
                                        $eventForms[$e]['event_forms'][$f]['data'][$i]['username'] = $u;
                                        $eventForms[$e]['event_forms'][$f]['data'][$i]['timestamp'] = $t;
                                }
                        }
                }

                $this->lock_status = $eventForms;
        }

        public function readStatus() {
                $this->processLockingApiRequest(false);
                $this->readCurrentLockStatus();
                return $this->formatReturnData();
        }

        public function lockInstruments() {
                return $this->updateLockStatus(true);
        }

        public function unlockInstruments() {
                return $this->updateLockStatus(false);
        }

        protected function updateLockStatus($lock=true) {
                $this->processLockingApiRequest(true);
                $this->readCurrentLockStatus();

                // update redcap_locking_data for submitted instruments
                $toChange = array();
                foreach ($this->lock_status as $eventId => $event) {
                        foreach ($event['event_forms'] as $form_name => $form_data) {
                                if (!$this->hasFormAccess($form_name)) {
                                        continue;
                                }
                                if (count($form_data['data']) > 0) {
                                        foreach ($form_data['data'] as $instance => $instanceData) {
                                                $locked = isset($instanceData['username']);
                                                if (($lock && !$locked) || (!$lock && $locked)) {
                                                        $toChange[] = array(
                                                                'record' => $this->record,
                                                                'event_id' => $eventId,
                                                                'instrument' => $form_name,
                                                                'instance' => $instance
                                                        );
                                                }
                                        }
                                }
                        }
                }

                foreach ($toChange as $thisChange) {
                        if ($lock) {
                                $result = $this->writeLock($thisChange['record'], $thisChange['event_id'], $thisChange['instrument'], $thisChange['instance']);
                                if ($result !== false) {
                                        $this->lock_status[$thisChange['event_id']]['event_forms'][$thisChange['instrument']]['data'][$thisChange['instance']]['username'] = $this->user;
                                        $this->lock_status[$thisChange['event_id']]['event_forms'][$thisChange['instrument']]['data'][$thisChange['instance']]['timestamp'] = $result;
                                }
                        } else {
                                $result = $this->writeUnlock($thisChange['record'], $thisChange['event_id'], $thisChange['instrument'], $thisChange['instance']);
                                if ($result) {
                                        $this->lock_status[$thisChange['event_id']]['event_forms'][$thisChange['instrument']]['data'][$thisChange['instance']]['username'] = '';
                                        $this->lock_status[$thisChange['event_id']]['event_forms'][$thisChange['instrument']]['data'][$thisChange['instance']]['timestamp'] = '';
                                }
                        }
                }

                return $this->formatReturnData();
        }

        /**
         * writeLock()
         * Unfortunately the core locking code is not callable so this is
         * taken and edited from v8.6.5/Locking/single_form_action.php
         * @param string $record
         * @param int|string $eventId
         * @param string $instrument
         * @param int|string $instance
         * @return string|false $timestamp (false on failure)
         */
        protected function writeLock($record, $eventId, $instrument, $instance) {
                if (!$this->hasFormAccess($instrument)) {
                        return false;
                }
                $projectId = $this->parsePositiveInt($this->project_id);
                $eventIdInt = $this->parsePositiveInt($eventId);
                $instanceInt = $this->parsePositiveInt($instance);
                if ($projectId === false || $eventIdInt === false || $instanceInt === false) {
                        return false;
                }

                $return = false;
                $ts = (new DateTime())->format('Y-m-d H:i:s');
                $sql = "INSERT INTO redcap_locking_data (project_id, record, event_id, form_name, username, timestamp, instance) "
                     . "VALUES (?, ?, ?, ?, ?, ?, ?)";
                $params = array($projectId, (string)$record, $eventIdInt, (string)$instrument, (string)$this->user, $ts, $instanceInt);
                $description = "Lock record (" . $this->PREFIX . ")";

                if ($this->query($sql, $params)) {
                        $log = "Record: $record";
                        if ($this->Proj->longitudinal) {
                                $log .= "\nEvent: " . REDCap::getEventNames(false, true, $eventIdInt);
                        }
                        $log .= "\nForm: $instrument\nInstance: $instanceInt";
                        Logging::logEvent($sql, "redcap_locking_data", "LOCK_RECORD", $record, $log, $description, '', '', '', true, $eventIdInt, $instanceInt);
                        $return = $ts;
                }
                return $return;
        }

        /**
         * writeUnlock()
         * Unfortunately the core unlocking code is not callable so this is
         * taken and edited from v8.6.5/Locking/single_form_action.php
         * @param string $record
         * @param int|string $eventId
         * @param string $instrument
         * @param int|string $instance
         * @return boolean $success
         */
        protected function writeUnlock($record, $eventId, $instrument, $instance) {
                if (!$this->hasFormAccess($instrument)) {
                        return false;
                }
                $projectId = $this->parsePositiveInt($this->project_id);
                $eventIdInt = $this->parsePositiveInt($eventId);
                $instanceInt = $this->parsePositiveInt($instance);
                if ($projectId === false || $eventIdInt === false || $instanceInt === false) {
                        return false;
                }

                $return = false;
                $params = array($projectId, (string)$record, $eventIdInt, (string)$instrument, $instanceInt);
                $sql = "DELETE FROM redcap_locking_data WHERE project_id = ? AND record = ? "
                     . "AND event_id = ? AND form_name = ? AND instance = ? LIMIT 1";
                $description = "Unlock record (" . $this->PREFIX . ")";

                // Regardless of whether the e-signature is shown or not, check first if an e-signature exists in case we need to negate it
                $sqle2 = "SELECT 1 FROM redcap_esignatures WHERE project_id = ? AND record = ? "
                       . "AND event_id = ? AND form_name = ? AND instance = ?";
                $esigCheck = $this->query($sqle2, $params);
                $hasEsig = ($esigCheck && $esigCheck->num_rows > 0);
                if ($hasEsig) {
                        // Negate the e-signature. NOTE: Anyone with locking privileges can negate an e-signature.
                        $sqle = "DELETE FROM redcap_esignatures WHERE project_id = ? AND record = ? "
                              . "AND event_id = ? AND form_name = ? AND instance = ? LIMIT 1";
                        $descriptione = "Negate e-signature (" . $this->PREFIX . ")";
                }

                if ($this->query($sql, $params)) {
                        $log = "Record: $record";
                        if ($this->Proj->longitudinal) {
                                $log .= "\nEvent: " . REDCap::getEventNames(false, true, $eventIdInt);
                        }
                        $log .= "\nForm: $instrument\nInstance: $instanceInt";
                        Logging::logEvent($sql, "redcap_locking_data", "LOCK_RECORD", $record, $log, $description, '', '', '', true, $eventIdInt, $instanceInt);

                        // Save and log e-signature action, if required
                        if ($hasEsig && $this->query($sqle, $params)) {
                                Logging::logEvent($sqle, "redcap_esignatures", "ESIGNATURE", $record, $log, $descriptione, '', '', '', true, $eventIdInt, $instanceInt);
                        }
                        $return = true;
                }
                return $return;
        }

        protected function formatReturnData() {
                switch ($this->returnFormat) {
                    case 'csv':
                        return $this->formatReturnDataCsv();
                    case 'json':
                        return $this->formatReturnDataJson();
                    default:
                        return $this->formatReturnDataXml();
                }
        }

        protected function formatReturnDataCsv() {
                $delim = ',';
                $includeEvent = $this->Proj->longitudinal;
                $response = "record," . (($includeEvent) ? 'redcap_event_name,' : '') . "instrument,instance,lock_status,username,timestamp";

                foreach ($this->lock_status as $event) {
                        $event_name = $event['event_name'];
                        foreach ($event['event_forms'] as $form_name => $form_data) {
                                if (count($form_data['data']) > 0) {
                                        foreach ($form_data['data'] as $instance => $instanceData) {
                                                $locked = isset($instanceData['username']) ? '1' : '0';
                                                $un = isset($instanceData['username']) ? $instanceData['username'] : '';
                                                $ts = isset($instanceData['timestamp']) ? $instanceData['timestamp'] : '';
                                                $response .=
                                                        PHP_EOL . $this->escapeCsvField($this->record) .
                                                        (($includeEvent) ? $delim . $this->escapeCsvField($event_name) : '') .
                                                        $delim . $this->escapeCsvField($form_name) .
                                                        $delim . $this->escapeCsvField($instance) .
                                                        $delim . $this->escapeCsvField($locked) .
                                                        $delim . $this->escapeCsvField($un) .
                                                        $delim . $this->escapeCsvField($ts);
                                        }
                                } else {
                                        $response .=
                                                PHP_EOL . $this->escapeCsvField($this->record) .
                                                (($includeEvent) ? $delim . $this->escapeCsvField($event_name) : '') .
                                                $delim . $this->escapeCsvField($form_name) .
                                                $delim .
                                                $delim .
                                                $delim .
                                                $delim;
                                }
                        }
                }
                return $response;
        }

        protected function formatReturnDataJson() {
                if (isset($this->get['raw'])) { return json_encode($this->lock_status); }

                $includeEvent = $this->Proj->longitudinal;
                $rtn = array();

                foreach ($this->lock_status as $event) {
                        $event_name = $event['event_name'];
                        foreach ($event['event_forms'] as $form_name => $form_data) {
                                if (count($form_data['data']) > 0) {
                                        foreach ($form_data['data'] as $instance => $instanceData) {
                                                $locked = isset($instanceData['username']) ? '1' : '0';
                                                $un = isset($instanceData['username']) ? $instanceData['username'] : '';
                                                $ts = isset($instanceData['timestamp']) ? $instanceData['timestamp'] : '';
                                                $thisForm = array();
                                                $thisForm['record'] = $this->record;
                                                if ($includeEvent) { $thisForm['redcap_event_name'] = $event_name; }
                                                $thisForm['instrument'] = $form_name;
                                                $thisForm['instance'] = $instance;
                                                $thisForm['locked'] = $locked;
                                                $thisForm['username'] = $un;
                                                $thisForm['timestamp'] = $ts;
                                                $rtn[] = $thisForm;
                                        }
                                } else {
                                        $thisForm = array();
                                        $thisForm['record'] = $this->record;
                                        if ($includeEvent) { $thisForm['redcap_event_name'] = $event_name; }
                                        $thisForm['instrument'] = $form_name;
                                        $thisForm['instance'] = '';
                                        $thisForm['locked'] = '';
                                        $thisForm['username'] = '';
                                        $thisForm['timestamp'] = '';
                                        $rtn[] = $thisForm;
                                }
                        }
                }
                return json_encode($rtn);
        }

        protected function formatReturnDataXml() {
                $includeEvent = $this->Proj->longitudinal;
                $response = '<?xml version="1.0" encoding="UTF-8" ?><lock_status>';
                $safeRecord = $this->escapeXml($this->record);

                foreach ($this->lock_status as $event) {
                        $safeEventName = $this->escapeXml($event['event_name']);
                        foreach ($event['event_forms'] as $form_name => $form_data) {
                                $safeFormName = $this->escapeXml($form_name);
                                if (count($form_data['data']) > 0) {
                                        foreach ($form_data['data'] as $instance => $instanceData) {
                                                $locked = isset($instanceData['username']) ? '1' : '0';
                                                $un = isset($instanceData['username']) ? $instanceData['username'] : '';
                                                $ts = isset($instanceData['timestamp']) ? $instanceData['timestamp'] : '';
                                                $response .=
                                                        "<record>{$safeRecord}</record>" .
                                                        (($includeEvent) ? "<redcap_event_name>{$safeEventName}</redcap_event_name>" : "") .
                                                        "<instrument>{$safeFormName}</instrument>" .
                                                        "<instance>" . $this->escapeXml($instance) . "</instance>" .
                                                        "<locked>" . $this->escapeXml($locked) . "</locked>" .
                                                        "<username>" . $this->escapeXml($un) . "</username>" .
                                                        "<timestamp>" . $this->escapeXml($ts) . "</timestamp>";
                                        }
                                } else {
                                        $response .=
                                                "<record>{$safeRecord}</record>" .
                                                (($includeEvent) ? "<redcap_event_name>{$safeEventName}</redcap_event_name>" : "") .
                                                "<instrument>{$safeFormName}</instrument>" .
                                                "<instance></instance>" .
                                                "<locked></locked>" .
                                                "<username></username>" .
                                                "<timestamp></timestamp>";
                                }
                        }
                }
                return $response . '</lock_status>';
        }
}
