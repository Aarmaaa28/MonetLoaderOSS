script_name('DialogGuard')
script_author('MonetLoader')
script_description('DialogGuard settings and detected-script unload control.')

local imgui = require 'mimgui'
local windowOpen = imgui.new.bool(false)
local protectionEnabled = imgui.new.bool(false)
local autoUnload = imgui.new.bool(true)
local blockUrls = imgui.new.bool(true)
local dialogMode = imgui.new.int(3)
local dialogAction = imgui.new.int(0)
local api

local function normalizePath(path)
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

local function refreshSettings()
  protectionEnabled[0] = api.is_enabled()
  autoUnload[0] = api.auto_unload()
  blockUrls[0] = api.block_urls()
  dialogMode[0] = api.mode()
  dialogAction[0] = api.action()
end

imgui.OnFrame(function()
  return windowOpen[0]
end, function()
  imgui.SetNextWindowSize(imgui.ImVec2(390, 0), imgui.Cond.FirstUseEver)
  imgui.Begin('DialogGuard settings', windowOpen, imgui.WindowFlags.AlwaysAutoResize)

  if imgui.Checkbox('Protection enabled', protectionEnabled) then
    api.set_enabled(protectionEnabled[0])
    dialogMode[0] = api.mode()
    protectionEnabled[0] = api.is_enabled()
  end
  if imgui.Checkbox('Unload the detected script automatically', autoUnload) then
    api.set_auto_unload(autoUnload[0])
  end
  if imgui.Checkbox('Block requests to detected URLs', blockUrls) then
    api.set_block_urls(blockUrls[0])
  end

  if imgui.ComboStr('Dialog protection', dialogMode,
      'Off\0Password only\0Sensitive dialogs\0All server dialogs\0') then
    api.set_mode(dialogMode[0])
    protectionEnabled[0] = api.is_enabled()
  end
  if imgui.ComboStr('Dialog response', dialogAction, 'Block\0Redact\0') then
    api.set_action(dialogAction[0])
  end

  imgui.TextWrapped('Any HTTP or HTTPS URL in a script can trigger detection. When automatic unload is on, only the matching MonetLoader script is unloaded.')
  imgui.Text('Changes are saved to DialogGuard.json.')
  imgui.End()
end)

function main()
  while not rawget(_G, 'dialog_guard') do wait(250) end
  api = rawget(_G, 'dialog_guard')
  while not isSampAvailable() do wait(0) end

  sampRegisterChatCommand('dgd', function()
    refreshSettings()
    windowOpen[0] = not windowOpen[0]
  end)

  local scriptRoot = normalizePath(getWorkingDirectory())
  while true do
    wait(200)
    local target = api.take_unload_request()
    while target do
      local path = normalizePath(target)
      if scriptRoot ~= '' and path:sub(1, #scriptRoot + 1) == scriptRoot .. '/' then
        for _, loaded in ipairs(script.list()) do
          if loaded ~= script.this and normalizePath(loaded.path) == path and not loaded.dead then
            local name = loaded.name
            loaded:unload()
            sampAddChatMessage('[DialogGuard] Requested unload of ' .. name .. ' after a security detection.', 0xFF6B6B)
            break
          end
        end
      end
      target = api.take_unload_request()
    end
  end
end
