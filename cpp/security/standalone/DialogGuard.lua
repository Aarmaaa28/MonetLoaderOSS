script_name('DialogGuard')
script_author('Aarmaaa28')
script_version('1.0.0')
script_version_number(1)
script_description('SA-MP dialog protection and script scanning.')

local chat_prefix = '{FFFFFF}[DialogGuard] {FF6B6B}'
local guard_api
local imgui
local ffi
local window_open
local protection_enabled
local protect_client_dialog_api
local show_alerts
local log_blocked_actions
local scan_scripts_at_startup
local continue_monitoring
local auto_unload_flagged_scripts
local protection_mode
local response_action
local trusted_scripts
local sensitive_keywords
local protected_dialog_ids

local function build_settings_window()
  if not imgui then return end
  local ok = pcall(function()
    assert(type(imgui.OnFrame) == 'function' and imgui.PushStyleVarVec2 ~= nil
        and imgui.PushStyleVarFloat ~= nil and imgui.PushStyleColor ~= nil
        and imgui.BeginTabBar ~= nil, "This version of mimgui doesn't provide all the controls DialogGuard needs.")

    window_open = imgui.new.bool(false)
    protection_enabled = imgui.new.bool(false)
    protect_client_dialog_api = imgui.new.bool(true)
    show_alerts = imgui.new.bool(true)
    log_blocked_actions = imgui.new.bool(true)
    scan_scripts_at_startup = imgui.new.bool(true)
    continue_monitoring = imgui.new.bool(false)
    auto_unload_flagged_scripts = imgui.new.bool(true)
    protection_mode = imgui.new.int(3)
    response_action = imgui.new.int(0)
    trusted_scripts = imgui.new.char[8192]()
    sensitive_keywords = imgui.new.char[8192]()
    protected_dialog_ids = imgui.new.char[2048]()

    local palette = {
      text = imgui.ImVec4(0.89, 0.93, 0.98, 1.00),
      muted = imgui.ImVec4(0.52, 0.61, 0.71, 1.00),
      accent = imgui.ImVec4(0.29, 0.82, 0.76, 1.00),
      success = imgui.ImVec4(0.40, 0.85, 0.63, 1.00),
      warning = imgui.ImVec4(0.98, 0.73, 0.35, 1.00),
      panel = imgui.ImVec4(0.08, 0.12, 0.18, 1.00),
      frame = imgui.ImVec4(0.10, 0.16, 0.23, 1.00),
      frame_hovered = imgui.ImVec4(0.14, 0.23, 0.31, 1.00),
      frame_active = imgui.ImVec4(0.17, 0.29, 0.36, 1.00),
      button = imgui.ImVec4(0.10, 0.31, 0.32, 1.00),
      button_hovered = imgui.ImVec4(0.13, 0.43, 0.43, 1.00),
      button_active = imgui.ImVec4(0.16, 0.52, 0.49, 1.00)
    }

    local theme_colors = {
      { imgui.Col.Text, palette.text },
      { imgui.Col.TextDisabled, palette.muted },
      { imgui.Col.WindowBg, imgui.ImVec4(0.045, 0.065, 0.095, 0.98) },
      { imgui.Col.ChildBg, palette.panel },
      { imgui.Col.PopupBg, imgui.ImVec4(0.07, 0.10, 0.15, 1.00) },
      { imgui.Col.Border, imgui.ImVec4(0.20, 0.30, 0.39, 0.70) },
      { imgui.Col.TitleBg, imgui.ImVec4(0.055, 0.085, 0.12, 1.00) },
      { imgui.Col.TitleBgActive, imgui.ImVec4(0.08, 0.14, 0.19, 1.00) },
      { imgui.Col.FrameBg, palette.frame },
      { imgui.Col.FrameBgHovered, palette.frame_hovered },
      { imgui.Col.FrameBgActive, palette.frame_active },
      { imgui.Col.CheckMark, palette.accent },
      { imgui.Col.SliderGrab, palette.accent },
      { imgui.Col.SliderGrabActive, palette.success },
      { imgui.Col.Button, palette.button },
      { imgui.Col.ButtonHovered, palette.button_hovered },
      { imgui.Col.ButtonActive, palette.button_active },
      { imgui.Col.Header, imgui.ImVec4(0.10, 0.23, 0.28, 1.00) },
      { imgui.Col.HeaderHovered, imgui.ImVec4(0.13, 0.34, 0.37, 1.00) },
      { imgui.Col.HeaderActive, imgui.ImVec4(0.16, 0.43, 0.43, 1.00) },
      { imgui.Col.Separator, imgui.ImVec4(0.19, 0.28, 0.36, 0.85) },
      { imgui.Col.SeparatorHovered, palette.accent },
      { imgui.Col.SeparatorActive, palette.accent },
      { imgui.Col.Tab, imgui.ImVec4(0.08, 0.15, 0.20, 1.00) },
      { imgui.Col.TabHovered, imgui.ImVec4(0.14, 0.34, 0.37, 1.00) },
      { imgui.Col.TabActive, imgui.ImVec4(0.11, 0.27, 0.30, 1.00) }
    }

    local function push_theme()
      imgui.PushStyleVarVec2(imgui.StyleVar.WindowPadding, imgui.ImVec2(18, 16))
      imgui.PushStyleVarVec2(imgui.StyleVar.FramePadding, imgui.ImVec2(11, 7))
      imgui.PushStyleVarVec2(imgui.StyleVar.ItemSpacing, imgui.ImVec2(10, 9))
      imgui.PushStyleVarFloat(imgui.StyleVar.WindowRounding, 10)
      imgui.PushStyleVarFloat(imgui.StyleVar.ChildRounding, 8)
      imgui.PushStyleVarFloat(imgui.StyleVar.FrameRounding, 6)
      imgui.PushStyleVarFloat(imgui.StyleVar.PopupRounding, 6)
      imgui.PushStyleVarFloat(imgui.StyleVar.WindowBorderSize, 1)
      imgui.PushStyleVarFloat(imgui.StyleVar.FrameBorderSize, 0)
      for _, color in ipairs(theme_colors) do
        imgui.PushStyleColor(color[1], color[2])
      end
    end

    local function pop_theme()
      imgui.PopStyleColor(#theme_colors)
      imgui.PopStyleVar(9)
    end

    local function section_heading(title, description)
      imgui.TextColored(palette.accent, title)
      if description then imgui.TextDisabled(description) end
      imgui.Spacing()
    end

    local function edit_list(id, label, description, buffer, height, save)
      imgui.Text(label)
      imgui.TextDisabled(description)
      imgui.SetNextItemWidth(-1)
      if imgui.InputTextMultiline then
        imgui.InputTextMultiline('##' .. id, buffer, ffi.sizeof(buffer), imgui.ImVec2(0, height))
      else
        imgui.InputText('##' .. id, buffer, ffi.sizeof(buffer))
      end
      if imgui.Button('Save list##' .. id) then
        save(ffi.string(buffer))
      end
      imgui.Separator()
    end

    local settings_frame = imgui.OnFrame(function()
      return window_open[0]
    end, function()
      local screen_width, screen_height = getScreenResolution()
      screen_width = tonumber(screen_width) or 800
      screen_height = tonumber(screen_height) or 600
      local width = math.min(560, math.max(320, screen_width - 32))
      local height = math.min(640, math.max(360, screen_height - 40))

      imgui.SetNextWindowPos(imgui.ImVec2(screen_width / 2, screen_height / 2),
          imgui.Cond.FirstUseEver, imgui.ImVec2(0.5, 0.5))
      imgui.SetNextWindowSize(imgui.ImVec2(width, height), imgui.Cond.FirstUseEver)
      push_theme()

      if imgui.Begin('DialogGuard', window_open, imgui.WindowFlags.NoCollapse) then
        protection_enabled[0] = guard_api.is_enabled()
        local paused_after_scan = guard_api.startup_scan_paused()
        if paused_after_scan then
          imgui.TextColored(palette.warning, 'Paused after the startup scan')
          if imgui.Button('Resume protection') then
            guard_api.set_enabled(true)
            protection_enabled[0] = guard_api.is_enabled()
            protection_mode[0] = guard_api.protection_mode()
          end
        elseif protection_enabled[0] then
          imgui.TextColored(palette.success, 'Protection is active')
        else
          imgui.TextColored(palette.muted, 'Protection is off')
        end
        imgui.TextDisabled('Settings are saved automatically. Save each custom list after editing it.')
        imgui.Separator()

        if imgui.BeginTabBar('##dialogguard_tabs') then
          if imgui.BeginTabItem('Protection') then
            section_heading('Dialog protection', 'Choose which server dialogs to protect, or turn protection off.')
            if imgui.Checkbox('Enable dialog protection', protection_enabled) then
              guard_api.set_enabled(protection_enabled[0])
              protection_enabled[0] = guard_api.is_enabled()
              protection_mode[0] = guard_api.protection_mode()
            end
            imgui.Spacing()
            section_heading('Server dialogs', 'Choose which server prompts to protect.')
            imgui.SetNextItemWidth(-1)
            if imgui.ComboStr('Protection mode', protection_mode,
                'Off\0Password dialogs\0Sensitive input dialogs\0All server dialogs\0') then
              guard_api.set_protection_mode(protection_mode[0])
              protection_enabled[0] = guard_api.is_enabled()
            end
            imgui.SetNextItemWidth(-1)
            if imgui.ComboStr('Response action', response_action, 'Block\0Redact sensitive text\0') then
              guard_api.set_response_action(response_action[0])
            end
            if imgui.Checkbox('Protect client-side dialog APIs', protect_client_dialog_api) then
              guard_api.set_client_dialog_api_protection(protect_client_dialog_api[0])
            end
            imgui.TextDisabled('Block prevents the response from being sent. Redact sends it with the input replaced by [REDACTED].')
            imgui.EndTabItem()
          end

          if imgui.BeginTabItem('Monitoring') then
            section_heading('Script scanning', 'Choose what to scan and what to do when a script is flagged.')
            if imgui.Checkbox('Scan Lua scripts at startup', scan_scripts_at_startup) then
              guard_api.set_scan_scripts_at_startup(scan_scripts_at_startup[0])
            end
            if imgui.Checkbox('Continue monitoring after the startup scan', continue_monitoring) then
              guard_api.set_continue_monitoring(continue_monitoring[0])
            end
            imgui.TextDisabled('With startup scanning on and continued monitoring off, protection pauses after the scan. Queued unloads are still handled.')
            imgui.Spacing()
            if imgui.Checkbox('Automatically unload flagged scripts', auto_unload_flagged_scripts) then
              guard_api.set_auto_unload_flagged_scripts(auto_unload_flagged_scripts[0])
            end
            imgui.Spacing()
            section_heading('Alerts and logs', 'Choose which alerts to show and whether to log blocked actions.')
            if imgui.Checkbox('Show security alerts', show_alerts) then
              guard_api.set_show_alerts(show_alerts[0])
            end
            if imgui.Checkbox('Log blocked dialog actions', log_blocked_actions) then
              guard_api.set_log_blocked_actions(log_blocked_actions[0])
            end
            imgui.TextDisabled('SA-MP chat messages and logs include full URLs, which may contain sensitive query parameters.')
            imgui.EndTabItem()
          end

          if imgui.BeginTabItem('Lists') then
            section_heading('Custom lists', 'Enter entries separated by commas, then save each list.')
            edit_list('trusted_scripts', 'Trusted scripts',
                'File names, paths, or SHA-256 hashes of scripts to trust.',
                trusted_scripts, 74, guard_api.set_trusted_scripts)
            edit_list('sensitive_keywords', 'Sensitive keywords',
                'Words used to identify dialogs that may contain sensitive information.',
                sensitive_keywords, 74, guard_api.set_sensitive_keywords)
            edit_list('protected_dialog_ids', 'Protected dialog IDs',
                'Additional dialog IDs to protect (0–32767).',
                protected_dialog_ids, 56, guard_api.set_protected_dialog_ids)
            imgui.EndTabItem()
          end

          if imgui.BeginTabItem('About') then
            section_heading('DialogGuard', 'Protect SA-MP dialogs and scan Lua scripts.')
            imgui.TextWrapped('Use /dgd to reopen this window, or edit DialogGuard.json directly.')
            imgui.Spacing()
            imgui.Text('URLs found in scripts: %d', guard_api.script_url_count())
            imgui.TextWrapped("DialogGuard scans script text only. It doesn't inspect or block network requests or TLS traffic.")
            if paused_after_scan then
              imgui.TextWrapped('The startup scan is complete. Resume protection here, or enable continued monitoring to catch scripts loaded later.')
            else
              imgui.TextWrapped('If DialogGuard flags a trusted script, turn off automatic unloading in Monitoring.')
            end
            imgui.EndTabItem()
          end
          imgui.EndTabBar()
        end
      end
      imgui.End()
      pop_theme()
    end)
    settings_frame.HideCursor = false
    settings_frame.LockPlayer = true
  end)
  if not ok then imgui = nil end
end

local function normalize_path(path)
  path = tostring(path):gsub('\\', '/'):gsub('^[@=]', '')
  local absolute = path:sub(1, 1) == '/'
  local parts = {}
  for part in path:gmatch('[^/]+') do
    if part == '..' then
      if #parts > 0 and parts[#parts] ~= '..' then
        table.remove(parts)
      elseif not absolute then
        parts[#parts + 1] = part
      end
    elseif part ~= '.' then
      parts[#parts + 1] = part
    end
  end
  return (absolute and '/' or '') .. table.concat(parts, '/')
end

local function set_buffer(buffer, text)
  local capacity = ffi.sizeof(buffer)
  ffi.fill(buffer, capacity, 0)
  text = tostring(text or '')
  if capacity > 0 then ffi.copy(buffer, text, math.min(#text, capacity - 1)) end
end

local function refresh_settings()
  if not imgui or not guard_api then return end
  protection_enabled[0] = guard_api.is_enabled()
  protect_client_dialog_api[0] = guard_api.client_dialog_api_protection()
  show_alerts[0] = guard_api.show_alerts()
  log_blocked_actions[0] = guard_api.log_blocked_actions()
  scan_scripts_at_startup[0] = guard_api.scan_scripts_at_startup()
  continue_monitoring[0] = guard_api.continue_monitoring()
  auto_unload_flagged_scripts[0] = guard_api.auto_unload_flagged_scripts()
  protection_mode[0] = guard_api.protection_mode()
  response_action[0] = guard_api.response_action()
  set_buffer(trusted_scripts, guard_api.trusted_scripts())
  set_buffer(sensitive_keywords, guard_api.sensitive_keywords())
  set_buffer(protected_dialog_ids, guard_api.protected_dialog_ids())
end

function main()
  local imgui_ok, imgui_module = pcall(require, 'mimgui')
  local ffi_ok, ffi_module = pcall(require, 'ffi')
  if imgui_ok and ffi_ok and type(imgui_module) == 'table' then
    imgui = imgui_module
    ffi = ffi_module
    build_settings_window()
  end

  for _ = 1, 360 do
    guard_api = rawget(_G, 'dialog_guard')
    if type(guard_api) == 'table' then break end
    wait(250)
  end
  while not isSampAvailable() do wait(0) end

  local api_version = type(guard_api) == 'table' and tonumber(guard_api.version) or nil
  local required_api_functions = {
    'is_enabled', 'startup_scan_paused', 'set_enabled',
    'client_dialog_api_protection', 'set_client_dialog_api_protection',
    'show_alerts', 'set_show_alerts', 'log_blocked_actions', 'set_log_blocked_actions',
    'scan_scripts_at_startup', 'set_scan_scripts_at_startup', 'continue_monitoring',
    'set_continue_monitoring', 'auto_unload_flagged_scripts', 'set_auto_unload_flagged_scripts',
    'protection_mode', 'set_protection_mode', 'response_action', 'set_response_action',
    'trusted_scripts', 'set_trusted_scripts', 'sensitive_keywords', 'set_sensitive_keywords',
    'protected_dialog_ids', 'set_protected_dialog_ids', 'script_url_count',
    'take_script_unload', 'finish_script_unload'
  }
  if api_version and api_version >= 6 then
    for _, name in ipairs(required_api_functions) do
      if type(guard_api[name]) ~= 'function' then
        guard_api = nil
        break
      end
    end
  else
    guard_api = nil
  end
  if not guard_api then
    sampRegisterChatCommand('dgd', function()
      sampAddChatMessage(chat_prefix .. "DialogGuard couldn't load. Check the AML log, then restart the game.", 0xF1C40F)
    end)
    sampAddChatMessage(chat_prefix .. "DialogGuard couldn't load. Check the AML log, then restart the game.", 0xF1C40F)
    return
  end

  if imgui then
    sampRegisterChatCommand('dgd', function()
      refresh_settings()
      window_open[0] = not window_open[0]
    end)
  else
    sampRegisterChatCommand('dgd', function()
      sampAddChatMessage(chat_prefix .. 'Install mimgui to use the settings window.', 0xF1C40F)
    end)
    sampAddChatMessage(chat_prefix .. "The settings window isn't available. You can change settings in DialogGuard.json.", 0xF1C40F)
  end

  while true do
    wait(200)
    local unload_request = guard_api.take_script_unload()
    while unload_request do
      local requested_path = normalize_path(unload_request)
      local loaded_name
      local unload_succeeded = pcall(function()
        for _, loaded_script in ipairs(script.list()) do
          if loaded_script ~= script.this and not loaded_script.dead
              and normalize_path(loaded_script.path) == requested_path then
            loaded_name = loaded_script.name or requested_path
            loaded_script:unload()
            break
          end
        end
      end)
      guard_api.finish_script_unload()
      if not unload_succeeded then
        sampAddChatMessage(chat_prefix .. "Couldn't unload the flagged script.", 0xFF6B6B)
      elseif loaded_name then
        sampAddChatMessage(chat_prefix .. 'Unloading ' .. loaded_name .. '.', 0xFF6B6B)
      end
      unload_request = guard_api.take_script_unload()
    end
  end
end
