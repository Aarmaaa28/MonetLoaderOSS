script_name('DialogGuard')
script_author('Aarmaaa28')
script_version('1.0.0')
script_version_number(1)
script_description('DialogGuard settings and automatic unloading for flagged scripts.')

local chat_prefix = '{FFFFFF}[DialogGuard] {FF6B6B}'
local guard_api
local imgui
local window_open
local protection_enabled
local automatic_unload
local block_detected_urls
local dialog_protection_mode
local dialog_response_action

local imgui_ok, imgui_module = pcall(require, 'mimgui')
if imgui_ok and type(imgui_module) == 'table' then
  imgui = imgui_module
  local ui_ok = pcall(function()
    window_open = imgui.new.bool(false)
    protection_enabled = imgui.new.bool(false)
    automatic_unload = imgui.new.bool(true)
    block_detected_urls = imgui.new.bool(true)
    dialog_protection_mode = imgui.new.int(3)
    dialog_response_action = imgui.new.int(0)

    imgui.OnFrame(function()
      return window_open[0]
    end, function()
      imgui.SetNextWindowSize(imgui.ImVec2(390, 0), imgui.Cond.FirstUseEver)
      imgui.Begin('DialogGuard settings', window_open, imgui.WindowFlags.AlwaysAutoResize)

      if imgui.Checkbox('Enable DialogGuard protection', protection_enabled) then
        guard_api.set_enabled(protection_enabled[0])
        dialog_protection_mode[0] = guard_api.mode()
        protection_enabled[0] = guard_api.is_enabled()
      end
      if imgui.Checkbox('Automatically unload flagged scripts', automatic_unload) then
        guard_api.set_auto_unload(automatic_unload[0])
      end
      if imgui.Checkbox('Block requests to detected URLs', block_detected_urls) then
        guard_api.set_block_urls(block_detected_urls[0])
      end

      if imgui.ComboStr('Dialog protection', dialog_protection_mode,
          'Off\0Password dialogs\0Sensitive input dialogs\0All server dialogs\0') then
        guard_api.set_mode(dialog_protection_mode[0])
        protection_enabled[0] = guard_api.is_enabled()
      end
      if imgui.ComboStr('Response action', dialog_response_action, 'Block\0Redact\0') then
        guard_api.set_action(dialog_response_action[0])
      end

      imgui.TextWrapped('DialogGuard ignores URLs on wearedevs.net and luaobfuscator.com, including their subdomains. Other HTTP or HTTPS URLs can trigger an alert. Automatic unloading affects only the script that triggered it.')
      imgui.Text('Settings are saved to DialogGuard.json.')
      imgui.End()
    end)
  end)
  if not ui_ok then imgui = nil end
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

local function refresh_settings()
  if not imgui or not guard_api then return end
  protection_enabled[0] = guard_api.is_enabled()
  automatic_unload[0] = guard_api.auto_unload()
  block_detected_urls[0] = guard_api.block_urls()
  dialog_protection_mode[0] = guard_api.mode()
  dialog_response_action[0] = guard_api.action()
end

function main()
  while not rawget(_G, 'dialog_guard') do wait(250) end
  guard_api = rawget(_G, 'dialog_guard')
  while not isSampAvailable() do wait(0) end

  if imgui then
    sampRegisterChatCommand('dgd', function()
      refresh_settings()
      window_open[0] = not window_open[0]
    end)
  else
    sampAddChatMessage(chat_prefix .. 'Settings UI unavailable; security monitoring remains active.', 0xF1C40F)
  end

  while true do
    wait(200)
    local unload_request = guard_api.take_unload_request()
    while unload_request do
      local requested_path = normalize_path(unload_request)
      for _, loaded_script in ipairs(script.list()) do
        if loaded_script ~= script.this and not loaded_script.dead
            and normalize_path(loaded_script.path) == requested_path then
          local script_name = loaded_script.name
          loaded_script:unload()
          sampAddChatMessage(chat_prefix .. 'Queued ' .. script_name .. ' for unloading after a security alert.', 0xFF6B6B)
          break
        end
      end
      unload_request = guard_api.take_unload_request()
    end
  end
end
